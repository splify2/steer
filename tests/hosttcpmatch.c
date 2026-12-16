/* Готовое устройство VpnService без root: пакетная пара вместо TUN,
 * эхо-узел с установщиком и тот же узел в цикле рабочего. */
#define _GNU_SOURCE
#include "stack.h"
#include "platform.h"
#include "run.h"
#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Доступно только при сборке стека с STEER_HOSTTCP_TEST. */
size_t hosttcp_test_mem_kib(void);

const struct platform_ops *plat(void) { abort(); }
const char *steer_state_dir(void) { abort(); }
int run_quiet(const char *const argv[]) { (void)argv; abort(); }

#define TOTAL (1024u * 1024)
#define MSS 1000
#define CLIENT 31000
#define LOSS (CLIENT + 6)
#define DATAGRAM (CLIENT + 7)
static int udp_revoked;
static int inloop;
static unsigned char expected[TOTAL];
struct echo {
    int fd, blocked, stale, eof;
    unsigned port;
    size_t len, received;
    unsigned char data[128 * 1024];
};

static void describe(const void *ctx, char *out, size_t n) {
    (void)ctx;
    snprintf(out, n, "эхо");
}
static void clear(void *s) { ((struct echo *)s)->fd = -1; }
static int node_fd(const void *s) { return ((const struct echo *)s)->fd; }
static void node_close(void *s) { if (node_fd(s) >= 0) close(node_fd(s)); }
static void take(void *dst, void *src) {
    ((struct echo *)dst)->fd = node_fd(src);
    clear(src);
}

static int connect_node(const void *ctx, void *s, int timeout) {
    (void)ctx; (void)timeout;
    struct echo *e = s;
    if (inloop) stack_sess_ready(s, 0);
    else {
        usleep(20000);
        e->fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        assert(e->fd >= 0);
    }
    return 0;
}
static void check_target(const struct flow_key *k) {
    unsigned char ip[16];
    assert((k->proto == 6 || k->proto == 17) && k->dport == 443);
    assert(inet_pton(k->v6 ? AF_INET6 : AF_INET, k->v6 ? "2001:db8::2" : "192.0.2.2", ip) == 1);
    assert(!memcmp(flow_dst_bytes(k), ip, flow_alen(k)));
}
static int filter(void *ctx, const struct flow_key *k, int udp) {
    (void)ctx;
    assert(!!udp == (k->proto == 17));
    check_target(k);
    if (udp && k->sport == CLIENT + 1) {
        __atomic_store_n(&udp_revoked, 1, __ATOMIC_RELEASE);
        stack_nodes_changed();
    }
    return k->sport == CLIENT + 1;
}
static int flow(const void *ctx, void *s, const struct flow_key *k, int udp) {
    (void)ctx;
    assert(!!udp == (k->proto == 17) && k->sport != CLIENT + 1);
    check_target(k);
    *(struct echo *)s = (struct echo){.fd = -1, .port = k->sport};
    return 0;
}
static size_t dgram_frame(const unsigned char *p, size_t n, unsigned char *out, size_t cap) {
    assert(n <= cap);
    memcpy(out, p, n);
    return n;
}
static int send_node(const void *ctx, void *s, const struct flow_key *k, int udp,
                     const unsigned char *p, size_t n) {
    (void)ctx;
    struct echo *e = s;
    assert(!!udp == (k->proto == 17) && e->port == k->sport);
    check_target(k);
    if (!n) return SEND_OK;
    if (!udp && (!e->blocked++ || (e->port == LOSS && e->blocked % 5 == 0))) return SEND_AGAIN;
    assert(n <= sizeof e->data - e->len && n <= TOTAL - e->received);
    assert(!memcmp(p, expected + e->received, n));
    memcpy(e->data + e->len, p, n);
    e->len += n;
    e->received += n;
    if (e->port == CLIENT + 3) {
        e->stale = 1;
        stack_nodes_changed();
    } else if (inloop) stack_sess_rx(s);
    else assert(!eventfd_write(e->fd, 1));
    return SEND_OK;
}
static int stale(const void *ctx, const void *s) {
    (void)ctx;
    const struct echo *e = s;
    return e->stale || (e->port == DATAGRAM && __atomic_load_n(&udp_revoked, __ATOMIC_ACQUIRE));
}
static long room(const void *ctx, void *s) {
    (void)ctx;
    struct echo *e = s;
    return sizeof e->data - e->len;
}
static int has_data(const void *s) { return ((const struct echo *)s)->len != 0; }
static int read_node(void *s, unsigned char *b, size_t cap, const unsigned char **p, size_t *n) {
    struct echo *e = s;
    if (!inloop) {
        eventfd_t v;
        eventfd_read(e->fd, &v);
    }
    if (!e->len && (e->received == TOTAL || e->eof)) return -1;
    *n = e->len < cap ? e->len : cap;
    *p = b;
    memcpy(b, e->data, *n);
    e->len -= *n;
    memmove(e->data, e->data + *n, e->len);
    return 0;
}
static int deliver(const void *ctx, void *s, int udp, const unsigned char *p, size_t n,
                   dialer_emit_fn emit, void *arg) {
    (void)ctx;
    assert(!!udp == (((const struct echo *)s)->port == DATAGRAM));
    return emit(arg, p, n);
}
static void loop_start(int w, int n) { assert(w >= 0 && n == 2); }
static void loop_poll(int ready) { (void)ready; }
static int loop_wait(void) { return -1; }
static void loop_stop(void) {}
static int aborted(const void *s) { (void)s; return 0; }

static int shutdown_node(void *ctx, const void *node, void *s) {
    (void)ctx; (void)node;
    struct echo *e = s;
    assert(e->received == 10 && !e->eof);
    e->eof = 1;
    stack_sess_rx(s);
    return SEND_OK;
}
static int read_end(void *ctx, const void *s) {
    (void)ctx;
    assert(((const struct echo *)s)->eof);
    return STACK_FLOW_END_EOF;
}
static int halfclose(void *ctx, const void *node, const void *s) {
    (void)ctx; (void)node; (void)s;
    return 1;
}

/* Завершаем процесс только когда рабочие разобрали последний FIN/RST.
 * SIGTERM заблокирован до запуска потоков, забирает его один sigwait. */
static void *check_close(void *arg) {
    int sig;
    assert(!sigwait(arg, &sig) && sig == SIGTERM);
    for (int i = 0; i < 3000; i++) {
        if (!hosttcp_test_mem_kib()) _exit(0);
        usleep(1000);
    }
    fprintf(stderr, "После закрытия осталось %zu КиБ\n", hosttcp_test_mem_kib());
    abort();
}

static void run_stack(int fd, const char *path) {
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    assert(!pthread_sigmask(SIG_BLOCK, &set, NULL));
    pthread_t watcher;
    assert(!pthread_create(&watcher, NULL, check_close, &set));
    struct tun_out out = {.device = "host", .mark = 1, .tcp_port = 12345};
    struct dialer_ops ops = {
        .name = "echo", .caps = inloop ? DC_INLOOP : DC_PRECONNECT, .sess_size = sizeof(struct echo),
        .describe = describe, .clear = clear, .close = node_close, .fd = node_fd,
        .dgram_frame = dgram_frame, .connect = connect_node, .take = take, .flow_open = flow, .send = send_node, .room = room,
        .stale = stale, .has_data = has_data, .read = read_node, .deliver = deliver,
        .loop_start = loop_start, .loop_poll = loop_poll, .loop_wait = loop_wait,
        .loop_stop = loop_stop, .aborted = aborted
    };
    struct dialer dial = {.ops = &ops};
    setenv("STEER_TUN_THREADS", inloop ? "2" : "1", 1);
    stack_set_flow_filter(filter, NULL);
    stack_set_fakeip_path(path);
    if (inloop == 2) {
        const struct stack_flow_extensions ext = {
            sizeof ext, STACK_FLOW_EXT_VERSION, NULL, shutdown_node, read_end, halfclose
        };
        stack_run_fd_ex(&out, &dial, fd, &ext, NULL, NULL);
    } else stack_run_fd(&out, &dial, fd, NULL, NULL);
    abort();
}

static int dev;
static struct flow_key client;
static unsigned char pkt[1600];
static uint16_t window;
static struct tcp_sack received;
static void put_sack(unsigned flags, const unsigned char *p, size_t len, const struct tcp_sack *sack) {
    struct flow_key *k = &client;
    unsigned mss = (flags & TCP_SYN) ? MSS : 0;
    int ws = mss && (k->sport == CLIENT || k->sport == LOSS) ? 3 : -1;
    size_t n = tcp_build_af(pkt, sizeof pkt, k->v6, flow_src_bytes(k), flow_dst_bytes(k),
                            k->sport, k->dport, k->seq, k->ack, flags, p, len, window, mss, ws, sack);
    assert(n && write(dev, pkt, n) == (ssize_t)n);
}
static void put(unsigned flags, const unsigned char *p, size_t len) {
    struct tcp_sack offer = {.permitted = client.sport == LOSS};
    put_sack(flags, p, len, flags & TCP_SYN ? &offer : NULL);
}
static size_t get(struct flow_key *k) {
    struct pollfd pf = {.fd = dev, .events = POLLIN};
    assert(poll(&pf, 1, 3000) == 1);
    ssize_t n = read(dev, pkt, sizeof pkt);
    size_t off;
    assert(n > 0 && !ip_parse_sack(pkt, n, k, &off, &received));
    assert(k->v6 == client.v6 && k->sport == 443 && k->dport == client.sport);
    assert(!memcmp(flow_src_bytes(k), flow_dst_bytes(&client), flow_alen(k)));
    assert(!memcmp(flow_dst_bytes(k), flow_src_bytes(&client), flow_alen(k)));
    assert((size_t)n - off <= MSS);
    memmove(pkt, pkt + off, n - off);
    return n - off;
}
/* На том же входе и с тем же фильтром, что и у TCP. Сначала два
 * отдельных сообщения в одной сессии, затем отказ до открытия новой.
 * Отзыв первой сессии проверяет общий счётчик памяти в check_close. */
static void datagrams(void) {
    const struct tun_dev tun = {.fd = dev};
    struct flow_key k;
    client.sport = DATAGRAM;
    size_t off = 0;
    for (unsigned i = 0; i < 3; i++) {
        const size_t len = i == 0 ? 37 : 723;
        if (i == 2) client.sport = CLIENT + 1;
        if (client.v6)
            assert(!udp_write_to_client6(&tun, client.src6, client.dst6, client.sport, 443,
                                         expected + off, len, 1));
        else
            assert(!udp_write_to_client(&tun, client.src, client.dst, client.sport, 443,
                                        expected + off, len, 1));
        if (i == 2) {
            struct pollfd pf = {.fd = dev, .events = POLLIN};
            assert(poll(&pf, 1, 3000) == 1);
            ssize_t n = read(dev, pkt, sizeof pkt);
            if (client.v6) assert(n >= 48 && pkt[6] == 58 && pkt[40] == 1 && pkt[41] == 4);
            else assert(n >= 28 && pkt[9] == 1 && pkt[20] == 3 && pkt[21] == 3);
            return;
        }
        assert(get(&k) == len && k.proto == 17 && !memcmp(pkt, expected + off, len));
        off += len;
    }
}

static void start(unsigned port, int fake) {
    client = (struct flow_key){.sport = port, .dport = 443, .v6 = !!inloop, .seq = UINT32_MAX - 10000};
    if (inloop) {
        inet_pton(AF_INET6, "2001:db8::1", client.src6);
        inet_pton(AF_INET6, fake ? "fdfe:dcba:9876::c612:1" : "2001:db8::2", client.dst6);
    } else {
        client.src = inet_addr("192.0.2.1");
        client.dst = inet_addr(fake ? "198.18.0.1" : "192.0.2.2");
    }
    if (fake == 2) {
        if (inloop) client.dst6[15] = 2;
        else client.dst = inet_addr("198.18.0.2");
    }
    struct flow_key k;
    window = 16384;
    put(TCP_SYN, NULL, 0);
    assert(!get(&k) && k.ack == client.seq + 1);
    if (port == CLIENT + 1 || fake == 2) { assert(k.tcp_flags & TCP_RST); return; }
    assert(k.tcp_flags == (TCP_SYN | TCP_ACK) && k.mss == (inloop ? 1440 : 1460));
    assert(k.ws_seen == (port == CLIENT || port == LOSS));
    assert(received.permitted == (port == LOSS));
    if (port == CLIENT || port == LOSS) {
        uint32_t seq = k.seq;
        put(TCP_SYN, NULL, 0);
        assert(!get(&k) && (k.tcp_flags & TCP_SYN) && k.seq == seq);
        assert(k.wscale == 2 && received.permitted == (port == LOSS));
    }
    client.ack = k.seq + 1;
    client.seq++;
    put(TCP_ACK, NULL, 0);
    assert(!get(&k) && k.tcp_flags == TCP_ACK && k.ack == client.seq);
    if (port == LOSS) while (k.window < 32768) assert(!get(&k));
}

/* Быстрый повтор ждём до 100 мс, обычный таймер срабатывает через 200 мс. */
#define FAST_LIMIT_NS 100000000ull
static uint64_t now_ns(void) {
    struct timespec ts;
    assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

static void transfer(void) {
    struct flow_key k;
    start(CLIENT, 1);
    /* Пропуск, повтор данных, закрытое окно клиента и потеря первого ответа. */
    client.seq++;
    put(TCP_ACK, expected + 1, 9);
    client.seq--;
    do { assert(!get(&k)); } while (k.ack != client.seq);
    assert(!received.count);
    window = 0;
    put(TCP_ACK, expected, 10);
    put(TCP_ACK, expected, 10);
    client.seq += 10;
    do { assert(!get(&k)); } while (k.ack != client.seq || k.window < 32768);
    window = 16384;
    put(TCP_ACK, NULL, 0);
    {
        size_t n;
        do { n = get(&k); } while (!n);
        assert(n == 10 && k.seq == client.ack && !memcmp(pkt, expected, 10));
    }
    /* Без SACK третий дубликат запускает быстрый повтор. */
    for (int i = 0; i < 2; i++) put(TCP_ACK, NULL, 0);
    struct pollfd pf = {.fd = dev, .events = POLLIN};
    assert(!poll(&pf, 1, 10));
    uint64_t before = now_ns();
    put(TCP_ACK, NULL, 0);
    assert(get(&k) == 10 && k.seq == client.ack && !memcmp(pkt, expected, 10));
    assert(now_ns() - before < FAST_LIMIT_NS);
    /* Потеряли и быстрый повтор. Дальше работает обычный таймер. */
    assert(get(&k) == 10 && k.seq == client.ack && !memcmp(pkt, expected, 10));
    assert(now_ns() - before >= FAST_LIMIT_NS);
    client.ack += 10;
    size_t done = 10;
    while (done < TOTAL) {
        /* Одно подтверждение более чем на 64 КиБ — проверка масштаба окна. */
        size_t end = done + 80000 < TOTAL ? done + 80000 : TOTAL;
        for (size_t sent = done; sent < end; ) {
            size_t n = end - sent > 1200 ? 1200 : end - sent;
            put(TCP_ACK | TCP_PSH, expected + sent, n);
            client.seq += n;
            sent += n;
        }
        while (done < end) {
            size_t n = get(&k);
            assert(k.tcp_flags & TCP_ACK);
            if (!n) continue;
            assert(k.seq == client.ack && n <= end - done && !memcmp(pkt, expected + done, n));
            done += n;
            client.ack += n;
        }
        assert(k.ack == client.seq);
        put(TCP_ACK, NULL, 0);
    }
    do { assert(!get(&k)); } while (!(k.tcp_flags & TCP_FIN));
    assert(k.seq == client.ack);
    assert(!get(&k) && (k.tcp_flags & TCP_FIN) && k.seq == client.ack);
    client.ack++;
    put(TCP_ACK | TCP_FIN, NULL, 0);
    client.seq++;
    assert(!get(&k) && k.tcp_flags == TCP_ACK && k.ack == client.seq);
}

#define PIECE 1024
#define PIECES 32
#define BATCH (PIECE * PIECES)

static uint32_t seed;
static unsigned pick(unsigned n) {
    seed = seed * 1664525u + 1013904223u;
    return (seed >> 8) % n;
}

static void shuffle(unsigned *order, unsigned n) {
    for (unsigned i = 0; i < n; i++) {
        unsigned j = pick(i + 1);
        order[i] = i;
        unsigned tmp = order[j];
        order[j] = order[i];
        order[i] = tmp;
    }
}

/* Первый сегмент потерян, остальные приходят вразброс. Пока не повторим
 * первый, проверяем границы каждого блока по своей карте принятых кусков. */
static void upload(size_t base) {
    struct flow_key k;
    unsigned order[PIECES - 1], seen[PIECES] = {0};
    shuffle(order, PIECES - 1);
    window = 0;
    for (unsigned i = 0; i < PIECES; i++) {
        unsigned part = order[i == PIECES - 1 ? 0 : i] + 1;
        seen[part] = 1;
        client.seq += part * PIECE;
        put(TCP_ACK, expected + base + part * PIECE, PIECE);
        client.seq -= part * PIECE;
        assert(!get(&k) && k.ack == client.seq && k.tcp_flags == TCP_ACK);
        unsigned runs = 0;
        for (unsigned j = 1; j < PIECES; j++) runs += seen[j] && !seen[j - 1];
        assert(received.count == (runs > TCP_SACK_MAX ? TCP_SACK_MAX : runs));
        unsigned reported[PIECES] = {0};
        for (unsigned j = 0; j < received.count; j++) {
            uint32_t l = received.block[j].left - client.seq;
            uint32_t r = received.block[j].right - client.seq;
            assert(l && l < r && r <= BATCH && !(l % PIECE) && !(r % PIECE));
            l /= PIECE;
            r /= PIECE;
            assert(!seen[l - 1] && (r == PIECES || !seen[r]));
            if (!j) assert(l <= part && part < r);
            for (unsigned x = l; x < r; x++) assert(seen[x] && !reported[x]++);
        }
    }
    /* Повтор с заходом на уже сохранённые байты. Первая копия остаётся. */
    unsigned char first[PIECE + 70];
    memcpy(first, expected + base, PIECE);
    memset(first + PIECE, 0xee, 70);
    put(TCP_ACK, first, sizeof first);
    client.seq += BATCH;
    do { assert(!get(&k) && k.ack == client.seq && !received.count); } while (!k.window);
    window = 16384;
    put(TCP_ACK, NULL, 0);
}

/* Собираем порцию на стороне устройства, затем доставляем клиенту
 * вперемешку, с дублем и двумя потерями. Дыры сообщает один ACK. */
static void download(size_t base) {
    struct flow_key k;
    unsigned char wire[BATCH], stream[BATCH];
    unsigned off[128], order[128], count = 0;
    for (unsigned n = 0; n < BATCH; ) {
        size_t len = get(&k);
        assert(k.ack == client.seq && !received.count);
        if (!len) continue;
        assert(k.seq == client.ack + n && len <= BATCH - n && count + 1 < 128);
        off[count++] = n;
        memcpy(wire + n, pkt, len);
        n += len;
    }
    off[count] = BATCH;
    unsigned a = pick(4), b = count / 2 + pick(4);
    shuffle(order, count);
    memset(stream, 0, sizeof stream);
    for (unsigned i = 0; i <= count; i++) {
        unsigned j = i == count ? count - 1 : order[i];
        if (j != a && j != b) memcpy(stream + off[j], wire + off[j], off[j + 1] - off[j]);
    }
    uint32_t seq = client.ack;
    client.ack += off[a];
    struct tcp_sack sack = { .count = 2, .block = {
        { seq + off[b + 1], seq + BATCH },
        { seq + off[a + 1], seq + off[b] }
    }};
    uint64_t before = now_ns();
    if (!base) {
        /* Нулевое окно, затем 32 << 3 байт. Вторая дыра пока за окном. */
        window = 0;
        put_sack(TCP_ACK, NULL, 0, &sack);
        struct pollfd pf = {.fd = dev, .events = POLLIN};
        assert(!poll(&pf, 1, 10));
        window = 32;
        put_sack(TCP_ACK, NULL, 0, &sack);
        assert(get(&k) == 256 && k.seq == client.ack);
        memcpy(stream + off[a], pkt, 256);
        off[a] += 256;
        window = 16384;
        /* Ближнего блока в следующем ACK нет, но клиент его уже получил. */
        sack.count = 1;
    }
    put_sack(TCP_ACK, NULL, 0, &sack);
    put_sack(TCP_ACK, NULL, 0, &sack);
    for (unsigned i = 0; i < 2; i++) {
        unsigned j = i ? b : a;
        size_t len = get(&k);
        assert(k.seq == seq + off[j] && len == off[j + 1] - off[j]);
        memcpy(stream + off[j], pkt, len);
    }
    assert(now_ns() - before < FAST_LIMIT_NS);
    assert(!memcmp(stream, expected + base, BATCH));
    client.ack = seq + BATCH;
    put(TCP_ACK, NULL, 0);
}

static void lossy(void) {
    struct flow_key k;
    seed = 0x2515ac;
    start(LOSS, 1);
    for (size_t base = 0; base < TOTAL; base += BATCH) {
        upload(base);
        download(base);
    }
    do { assert(!get(&k)); } while (!(k.tcp_flags & TCP_FIN));
    assert(k.seq == client.ack);
    client.ack++;
    put(TCP_ACK | TCP_FIN, NULL, 0);
    client.seq++;
    assert(!get(&k) && k.tcp_flags == TCP_ACK && k.ack == client.seq);
}

#ifdef STEER_MOBILE_LWIP
void mobile_lwip_peer(int, int, const uint8_t *, size_t);
#endif

int main(void) {
    char path[] = "/tmp/hosttcp.XXXXXX";
    FILE *f = fdopen(mkstemp(path), "w");
    assert(f && fprintf(f, "echo.test\t198.18.0.1\t192.0.2.2\t2001:db8::2\n") > 0 && !fclose(f));
    for (size_t i = 0; i < TOTAL; i++) expected[i] = (unsigned char)(i * 13 + (i >> 11));
    for (inloop = 0; inloop <= 2; inloop++) {
        int sv[2];
        assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, sv));
        pid_t pid = fork();
        assert(pid >= 0);
        if (!pid) {
            close(sv[0]);
            alarm(30);
            run_stack(sv[1], path);
        }
        close(sv[1]);
        dev = sv[0];
        struct flow_key k;
#ifdef STEER_MOBILE_LWIP
        if (inloop < 2) {
            pid_t peer = fork();
            assert(peer >= 0);
            if (!peer) {
                alarm(25);
                mobile_lwip_peer(dev, inloop, expected, TOTAL);
                _exit(0);
            }
            int rc;
            assert(waitpid(peer, &rc, 0) == peer && WIFEXITED(rc) && !WEXITSTATUS(rc));
        } else
#endif
        if (inloop == 2) {
            /* Клиент первым закрыл запись. FIN к узлу обязан дождаться SEND_AGAIN. */
            start(CLIENT + 4, 0);
            client.seq += 4;
            put(TCP_ACK | TCP_FIN, expected + 4, 6);
            client.seq -= 4;
            assert(!get(&k) && k.ack == client.seq && !received.count);
            put(TCP_ACK, expected, 4);
            client.seq += 11;
            size_t n;
            do { n = get(&k); } while (!n);
            assert(k.ack == client.seq && n == 10 && !memcmp(pkt, expected, n));
            client.ack += n;
            put(TCP_ACK, NULL, 0);
            assert(!get(&k) && (k.tcp_flags & TCP_FIN) && k.seq == client.ack);
            client.ack++;
            put(TCP_ACK, NULL, 0);
        } else {
            start(CLIENT + 1, 0);
            start(CLIENT + 5, 2);      /* адрес из пула без записи в снимке */
            start(CLIENT + 2, 0);
            put(TCP_RST, NULL, 0);
            put(TCP_ACK, NULL, 0);
            assert(!get(&k) && (k.tcp_flags & TCP_RST));
            transfer();
            lossy();
            start(CLIENT + 3, 0);
            put(TCP_ACK, expected, 10);
            do { assert(!get(&k)); } while (!(k.tcp_flags & TCP_RST));
            datagrams();
        }
        assert(!kill(pid, SIGTERM));
        int status;
        assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
        close(dev);
#ifdef STEER_MOBILE_LWIP
        if (inloop < 2) continue;
#endif
        if (inloop == 2) puts("hosttcpmatch: DC_INLOOP, FIN клиента до ответа узла, 0 КиБ — ok");
        else printf("hosttcpmatch: %s, 2 × 1 МиБ в обе стороны, потери, SACK, быстрый повтор, FIN/RST, UDP/ICMP, фильтр, смена узла, 0 КиБ — ok\n",
               inloop ? "IPv6, DC_INLOOP" : "IPv4, установщик");
    }
    unlink(path);
    return 0;
}
