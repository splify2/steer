/* Готовое устройство VpnService без root: пакетная пара вместо TUN,
 * эхо-узел с установщиком и тот же узел в цикле рабочего. */
#define _GNU_SOURCE
#include "stack.h"
#include "platform.h"
#include "run.h"
#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <unistd.h>

const struct platform_ops *plat(void) { abort(); }
const char *steer_state_dir(void) { abort(); }
int run_quiet(const char *const argv[]) { (void)argv; abort(); }

#define TOTAL (1024u * 1024)
#define MSS 1000
#define CLIENT 31000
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
    assert(k->proto == 6 && k->dport == 443);
    assert(inet_pton(k->v6 ? AF_INET6 : AF_INET, k->v6 ? "2001:db8::2" : "192.0.2.2", ip) == 1);
    assert(!memcmp(flow_dst_bytes(k), ip, flow_alen(k)));
}
static int filter(void *ctx, const struct flow_key *k, int udp) {
    (void)ctx;
    assert(!udp);
    check_target(k);
    return k->sport == CLIENT + 1;
}
static int flow(const void *ctx, void *s, const struct flow_key *k, int udp) {
    (void)ctx;
    assert(!udp && k->sport != CLIENT + 1);
    check_target(k);
    *(struct echo *)s = (struct echo){.fd = -1, .port = k->sport};
    return 0;
}
static int send_node(const void *ctx, void *s, const struct flow_key *k, int udp,
                     const unsigned char *p, size_t n) {
    (void)ctx;
    struct echo *e = s;
    assert(!udp && e->port == k->sport);
    check_target(k);
    if (!n) return SEND_OK;
    if (!e->blocked++) return SEND_AGAIN;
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
static int stale(const void *ctx, const void *s) { (void)ctx; return ((const struct echo *)s)->stale; }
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
    (void)ctx; (void)s;
    assert(!udp);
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

static void run_stack(int fd, const char *path) {
    struct tun_out out = {.device = "host", .mark = 1, .tcp_port = 12345};
    struct dialer_ops ops = {
        .name = "echo", .caps = inloop ? DC_INLOOP : DC_PRECONNECT, .sess_size = sizeof(struct echo),
        .describe = describe, .clear = clear, .close = node_close, .fd = node_fd,
        .connect = connect_node, .take = take, .flow_open = flow, .send = send_node, .room = room,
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
static void put(unsigned flags, const unsigned char *p, size_t len) {
    struct flow_key *k = &client;
    unsigned mss = (flags & TCP_SYN) ? MSS : 0;
    int ws = mss && k->sport == CLIENT ? 3 : -1;
    size_t n = k->v6
        ? tcp_build6(pkt, sizeof pkt, k->src6, k->dst6, k->sport, k->dport, k->seq, k->ack,
                     flags, p, len, window, mss, ws)
        : tcp_build(pkt, sizeof pkt, k->src, k->dst, k->sport, k->dport, k->seq, k->ack,
                    flags, p, len, window, mss, ws);
    assert(n && write(dev, pkt, n) == (ssize_t)n);
}
static size_t get(struct flow_key *k) {
    struct pollfd pf = {.fd = dev, .events = POLLIN};
    assert(poll(&pf, 1, 3000) == 1);
    ssize_t n = read(dev, pkt, sizeof pkt);
    size_t off;
    assert(n > 0 && !ip_parse(pkt, n, k, &off));
    assert(k->v6 == client.v6 && k->sport == 443 && k->dport == client.sport);
    assert(!memcmp(flow_src_bytes(k), flow_dst_bytes(&client), flow_alen(k)));
    assert(!memcmp(flow_dst_bytes(k), flow_src_bytes(&client), flow_alen(k)));
    assert((size_t)n - off <= MSS);
    memmove(pkt, pkt + off, n - off);
    return n - off;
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
    assert(k.ws_seen == (port == CLIENT));
    if (port == CLIENT) {
        uint32_t seq = k.seq;
        put(TCP_SYN, NULL, 0);
        assert(!get(&k) && (k.tcp_flags & TCP_SYN) && k.seq == seq);
        assert(k.wscale >= 1);
    }
    client.ack = k.seq + 1;
    client.seq++;
    put(TCP_ACK, NULL, 0);
    assert(!get(&k) && k.tcp_flags == TCP_ACK && k.ack == client.seq);
}
static void transfer(void) {
    struct flow_key k;
    start(CLIENT, 1);
    /* Пропуск, повтор данных, закрытое окно клиента и потеря первого ответа. */
    client.seq++;
    put(TCP_ACK, expected, 10);
    client.seq--;
    do { assert(!get(&k)); } while (k.ack != client.seq);
    window = 0;
    put(TCP_ACK, expected, 10);
    put(TCP_ACK, expected, 10);
    client.seq += 10;
    do { assert(!get(&k)); } while (k.ack != client.seq || k.window < 32768);
    window = 16384;
    put(TCP_ACK, NULL, 0);
    for (int i = 0; i < 2; i++) {
        size_t n;
        do { n = get(&k); } while (!n);
        assert(n == 10 && k.seq == client.ack && !memcmp(pkt, expected, 10));
    }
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
        if (inloop == 2) {
            /* Клиент первым закрыл запись. FIN к узлу обязан дождаться SEND_AGAIN. */
            start(CLIENT + 4, 0);
            put(TCP_ACK | TCP_FIN, expected, 10);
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
            start(CLIENT + 3, 0);
            put(TCP_ACK, expected, 10);
            do { assert(!get(&k)); } while (!(k.tcp_flags & TCP_RST));
        }
        assert(!kill(pid, SIGTERM));
        int status;
        assert(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
        close(dev);
        if (inloop == 2) puts("hosttcpmatch: DC_INLOOP, FIN клиента до ответа узла — ok");
        else printf("hosttcpmatch: %s, 1 МиБ в обе стороны, повторы, FIN/RST, фильтр, смена узла — ok\n",
               inloop ? "IPv6, DC_INLOOP" : "IPv4, установщик");
    }
    unlink(path);
    return 0;
}
