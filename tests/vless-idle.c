/* Живые stack_run_fd, установщик, VLESS и xmux. Только устройство и сервер
 * заменены парами сокетов. --tcp использует настоящий TCP на петле и теряет
 * входящие пакеты фильтром одного принятого сокета, без прав и правил хоста. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <linux/filter.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "stack.h"
#include "vldial.h"
#include "client.h"
#include "sublink.h"
#include "run.h"

int run_quiet(const char *const argv[]) { (void)argv; abort(); }

enum path { TCP, DNS, NEW_TCP, SLOW_TCP, XMUX, ACTIVE_XMUX, BURST, SPLIT_STREAM, SPLIT_PACKET };
static int real_tcp, mux, udp, dev, slow, split;
static atomic_int headers;
static atomic_int first_peer = -1, first_client = -1, dials, lost, pings, leaks, jump, suspended;
static struct vless_node node = {.name="idle", .uuid="00112233-4455-6677-8899-aabbccddeeff",
    .host="test.invalid", .port=443, .security="none", .path="/xh", .mode="stream-one"};
static struct xh_config cfg = {.concurrency={8,8}};

/* Меняем только возраст, измеряем настоящим монотонным временем. */
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    int r = __real_clock_gettime(id, ts);
    if (!r && (id == CLOCK_BOOTTIME || (id == CLOCK_MONOTONIC && !suspended))) ts->tv_sec += jump;
    return r;
}
static int64_t micros(void) {
    struct timespec ts;
    assert(!__real_clock_gettime(CLOCK_MONOTONIC, &ts));
    return (int64_t)ts.tv_sec * 1000000 + ts.tv_nsec / 1000;
}

/* В песочнице send(2) недоступен даже для пары AF_UNIX. У тестовых
 * сообщений сохраняем флаги, используя sendmsg(2). */
ssize_t __real_send(int, const void *, size_t, int);
ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    if (real_tcp) return __real_send(fd, buf, n, flags);
    struct iovec vec = {(void *)buf, n};
    struct msghdr msg = {.msg_iov=&vec, .msg_iovlen=1};
    return sendmsg(fd, &msg, flags);
}

/* На AF_UNIX нет TCP_INFO. Модель RTO без единого ACK на первом пути.
 * В режиме --tcp подмены нет, включая все настройки и счётчики TCP. */
int __real_getsockopt(int, int, int, void *, socklen_t *);
int __wrap_getsockopt(int fd, int level, int opt, void *val, socklen_t *len) {
    if (!real_tcp && fd == first_client && level == IPPROTO_TCP && opt == TCP_INFO) {
        struct tcp_info info = {.tcpi_state=TCP_ESTABLISHED};
        if (lost) {
            info.tcpi_unacked = 1;
            info.tcpi_retransmits = 3;
            info.tcpi_last_ack_recv = info.tcpi_last_data_recv = 60000;
        }
        assert(*len >= sizeof info);
        memcpy(val, &info, sizeof info);
        *len = sizeof info;
        return 0;
    }
    return __real_getsockopt(fd, level, opt, val, len);
}

static int read_all(int fd, unsigned char *p, size_t n) {
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r <= 0) return 0;
        p += r;
        n -= (size_t)r;
    }
    return 1;
}

static void *server(void *arg) {
    /* После закрытия старой пары ОС может повторно выдать тот же fd. */
    int old = (intptr_t)arg < 0;
    int fd = abs((int)(intptr_t)arg);
    unsigned char b[16384], h[9];
    int first = 1;
    if (mux) {
        if (!read_all(fd, b, 24)) goto end;
        assert(!memcmp(b, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24));
    }
    for (;;) {
        int dead;
        if (mux) {
            if (!read_all(fd, h, 9)) break;
            size_t n = (h[0]<<16) + (h[1]<<8) + h[2];
            assert(n <= sizeof b && read_all(fd, b, n));
            dead = old && lost;
            if (h[3] == 6) {
                assert(n == 8);
                pings++;
                if (dead) continue;
                h[4] = 1;
                usleep(10000);
                assert(write(fd, h, 9) == 9 && write(fd, b, 8) == 8);
            }
            if (h[3] == 1) {
                if (split && dead) leaks++;
                headers++;
            }
            if (split || h[3] != 0 || !n) continue;
            if (!dead) assert(n == 27);
        } else {
            if (first && !read_all(fd, b, 26)) break;
            if (!read_all(fd, b + 26, udp ? 3 : 1)) break;
            dead = old && lost;
        }
        if (dead) { leaks++; continue; }
        if (slow && !first) usleep(4100000);
        /* Настоящие заголовки запроса и ответа VLESS, один байт приложения. */
        assert(!b[0] && !b[17] && b[18] == (udp ? 2 : 1) && b[21] == 1);
        usleep(10000);
        if (mux) {
            unsigned char resp[] = {0,0,1,1,4,0,0,0,0,0x88, 0,0,3,0,0,0,0,0,0,0,0,b[26]};
            memcpy(resp+5, h+5, 4);
            memcpy(resp+15, h+5, 4);
            assert(write(fd, resp, sizeof resp) == sizeof resp);
        } else {
            unsigned char resp[] = {0,0,0,1,b[udp ? 28 : 26]};
            if (!udp) resp[2] = b[26];
            assert(write(fd, resp + (first ? 0 : 2), (first ? 2 : 0) + (udp ? 3 : 1)) ==
                   (first ? 2 : 0) + (udp ? 3 : 1) || errno == EPIPE);
        }
        first = 0;
    }
end:
    close(fd);
    return NULL;
}

int hsdl_test_dial(const char *host, uint16_t port, int timeout_s) {
    (void)host; (void)port; (void)timeout_s;
    int sp[2];
    usleep(20000);
    if (!real_tcp) assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, sp));
    else {
        struct sockaddr_in sa = {.sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        socklen_t n = sizeof sa;
        int ls = socket(AF_INET, SOCK_STREAM, 0);
        assert(ls >= 0 && !bind(ls, (void *)&sa, n) && !listen(ls, 1));
        assert(!getsockname(ls, (void *)&sa, &n));
        sp[0] = socket(AF_INET, SOCK_STREAM, 0);
        assert(sp[0] >= 0 && !connect(sp[0], (void *)&sa, n));
        sp[1] = accept(ls, NULL, NULL);
        assert(sp[1] >= 0);
        close(ls);
        int one = 1;
        for (int i=0; i<2; ++i) assert(!setsockopt(sp[i], IPPROTO_TCP, TCP_NODELAY, &one, sizeof one));
    }
    int first = ++dials == 1;
    if (first) { first_client = sp[0]; first_peer = sp[1]; }
    else if (sp[0] == first_client) first_client = -1;
    pthread_t tid;
    assert(!pthread_create(&tid, NULL, server, (void *)(intptr_t)(first ? -sp[1] : sp[1])));
    pthread_detach(tid);
    return sp[0];
}

static void *stack(void *arg) {
    struct tun_out out = {.device="idle"};
    struct dialer d = {.ops=&vless_dialer, .ctx=&node, .silence_s=30};
    stack_run_fd(&out, &d, (int)(intptr_t)arg, NULL, NULL);
    abort();
}

static struct flow_key k;
static void send_tcp(unsigned flags, const unsigned char *data) {
    unsigned char buf[128];
    size_t n = tcp_build(buf, sizeof buf, k.src, k.dst, k.sport, k.dport,
                         k.seq, k.ack, flags, data, !!data, 16384, flags & TCP_SYN ? 1200 : 0, -1);
    assert(n && write(dev, buf, n) == (ssize_t)n);
}

/* 1 — первый байт данных, 0 — истёк бюджет наблюдения, -1 — RST. */
static int exchange(int fresh, unsigned char x, int budget_ms) {
    int64_t end = micros() + 1000LL * budget_ms;
    if (udp) {
        struct tun_dev t = {.fd=dev};
        assert(!udp_write_to_client(&t, k.src, k.dst, k.sport, 53, &x, 1, 0));
    } else if (fresh) {
        k.sport++;
        k.seq = 1;
        k.ack = 0;
        send_tcp(TCP_SYN, NULL);
    } else send_tcp(TCP_ACK, &x);
    for (;;) {
        struct pollfd p = {.fd=dev, .events=POLLIN};
        int ms = (int)((end-micros())/1000);
        if (ms <= 0 || !poll(&p, 1, ms)) return 0;
        unsigned char buf[1600];
        struct flow_key rx = {0};
        size_t off;
        ssize_t n = read(dev, buf, sizeof buf);
        assert(n > 0 && !ip_parse(buf, n, &rx, &off));
        if (rx.dport != k.sport) continue;
        if (rx.tcp_flags & TCP_RST) return -1;
        if (rx.tcp_flags & TCP_SYN) {
            k.ack = rx.seq + 1;
            k.seq++;
            send_tcp(TCP_ACK, &x);
        } else if ((size_t)n > off) {
            assert((size_t)n == off + 1 && buf[off] == x);
            if (!udp) { k.ack++; k.seq++; send_tcp(TCP_ACK, NULL); }
            return 1;
        }
    }
}

static void *second_open(void *arg) {
    (void)arg;
    struct transport t;
    assert(!vless_connect(&node, &t, 3));
    transport_close(&t);
    return NULL;
}

static void lose_path(int gap) {
    if (real_tcp) {
        struct sock_filter deny[] = {BPF_STMT(BPF_RET|BPF_K, 0)};
        struct sock_fprog filter = {.len=1, .filter=deny};
        assert(!setsockopt(first_peer, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter));
    }
    lost = 1;
    jump = gap;
}

/* Отдельные GET и выгрузка. Пропадает только одна из двух связей.
 * Проверяем обе брони по числу реальных HEADERS до и после замены. */
static int split_trial(const char *name, int packet, int gap) {
    struct tr_node down;
    struct xh_config down_cfg = cfg;
    split = mux = 1;
    strcpy(node.type, "xhttp");
    strcpy(node.mode, packet ? "packet-up" : "stream-up");
    sl_tr_node(&node, &down);
    down.xh = &down_cfg;
    cfg.download = &down;
    node.xh = &cfg;
    for (int i = 1; i <= 2; i++) {
        struct transport t;
        assert(!vless_connect(&node, &t, 3));
        if (packet) assert(!transport_write(&t, (unsigned char *)"p", 1));
        for (int j = 0; headers < 2*i && j < 500; j++) usleep(2000);
        assert(headers == 2*i);
        transport_close(&t);
        usleep(30000);
        if (i == 1) {
            assert(dials == 2);
            lose_path(gap);
        }
    }
    printf("%-30s HEADERS=%d dial=%d ping=%d lost-headers=%d\n", name,
           (int)headers, (int)dials, (int)pings, (int)leaks);
    return leaks || dials != 3 || pings != (real_tcp ? 1 : 2);
}

static int trial(const char *name, enum path mode, int gap, int drop, int sleep_only, int ka, int expected) {
    if (mode == SPLIT_STREAM || mode == SPLIT_PACKET)
        return split_trial(name, mode == SPLIT_PACKET, gap);
    mux = mode == XMUX || mode == ACTIVE_XMUX || mode == BURST;
    udp = mode == DNS;
    slow = mode == SLOW_TCP;
    int fresh = mode == NEW_TCP || mode == XMUX || mode == BURST;
    int expect_rst = !fresh && !udp && drop;
    suspended = sleep_only;
    cfg.keepalive = ka;
    strcpy(node.type, mux ? "xhttp" : "tcp");
    if (mux) node.xh = &cfg;
    int sv[2];
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sv));
    dev = sv[0];
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, stack, (void *)(intptr_t)sv[1]));
    k = (struct flow_key){.src=inet_addr("192.0.2.1"), .dst=inet_addr("192.0.2.2"),
                         .sport=34000, .dport=443};
    assert(exchange(1, 'a', 2500) == 1 && dials == 1);
    if (fresh) send_tcp(TCP_RST, NULL);
    usleep(30000);
    if (drop) lose_path(gap);
    else jump = gap;
    int64_t t0 = micros();
    pthread_t competitor;
    if (mode == BURST) assert(!pthread_create(&competitor, NULL, second_open, NULL));
    int r = exchange(fresh, 'b', expect_rst || slow ? 5500 : 1800);
    int reset = r == -1;
    /* Приложение само переподключается. Используем другой байт, чтобы
     * автоматическое повторение старых данных было видно в результате. */
    if (reset && expect_rst) r = exchange(1, 'c', 1800);
    int64_t elapsed = micros() - t0;
    if (mode == BURST) assert(!pthread_join(competitor, NULL));
    printf("%-30s %s %.1f ms, dial=%d ping=%d lost-data=%d%s\n", name,
           r == 1 ? "TTFB" : r ? "RST" : "timeout", elapsed/1000.,
           (int)dials, (int)pings, (int)leaks, reset ? " (RST)" : "");
    int expect_ping = mux && fresh && gap >= 25 && gap < 300 && ka >= 0;
    return r != 1 || dials != expected || (fresh && leaks) || reset != expect_rst ||
           (pings != (expect_ping && !(real_tcp && drop)));
}

int main(int argc, char **argv) {
    real_tcp = argc == 2 && !strcmp(argv[1], "--tcp");
    assert(real_tcp || argc == 1);
    signal(SIGPIPE, SIG_IGN);
    setenv("STEER_TUN_SPARES", "0", 1);
    setenv("STEER_TUN_THREADS", "1", 1);
    int fail = 0;
    struct scenario { const char *name; enum path mode; int gap, drop, suspend, ka, count; };
    static const struct scenario cases[] = {
        {"split stream-up loss 35s", SPLIT_STREAM,35,1,0,0,3},
        {"split packet-up loss 35s", SPLIT_PACKET,35,1,0,0,3},
        {"xmux warm 2s", XMUX,2,0,0,0,1},
        {"xmux live 35s", XMUX,35,0,0,0,1},
        {"xmux blackhole 35s", XMUX,35,1,0,0,2},
        {"xmux parallel opens 35s", BURST,35,1,0,0,2},
        {"xmux suspend 90s, no PING", XMUX,90,1,1,-1,2},
        {"xmux suspend 310s", XMUX,310,1,1,0,2},
        {"UDP/53 warm 2s", DNS,2,0,0,0,1},
        {"UDP/53 suspend 60s", DNS,60,1,1,0,2},
        {"TCP new SYN 35s", NEW_TCP,35,0,0,0,2},
        {"TCP live 35s", TCP,35,0,0,0,1},
        {"TCP slow server 35s", SLOW_TCP,35,0,0,0,1},
        {"TCP blackhole 35s + new SYN", TCP,35,1,0,0,2},
        {"xmux active lost 35s + new SYN", ACTIVE_XMUX,35,1,0,0,2}
    };
    for (size_t i=0; i<sizeof cases/sizeof *cases; i++) {
        const struct scenario *s = &cases[i];
        pid_t pid = fork();
        assert(pid >= 0);
        if (!pid) {
            alarm(10);
            int rc = trial(s->name, s->mode, s->gap, s->drop, s->suspend, s->ka, s->count);
            fflush(stdout);
            _exit(rc);
        }
        int status;
        assert(waitpid(pid, &status, 0) == pid);
        if (!WIFEXITED(status) || WEXITSTATUS(status)) {
            fprintf(stderr, "FAIL %s (status %d)\n", s->name, status);
            fail++;
        }
    }
    return !!fail;
}
