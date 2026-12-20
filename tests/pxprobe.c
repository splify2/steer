/* pxprobe <ссылка> <tcp|udp> <адрес> <порт> [N]: прогнать поток или датаграммы через дайлер
 * протокола прокси (src/proto/proxy) до настоящего сервера (Xray) и напечатать ответы; код 0 — все
 * ответы пришли. Как tests/xudpprobe.c: дайлер драйвится напрямую (clear, flow_open, connect, send,
 * read, deliver), без TUN и стека — для проверки провода это то же, что делает стек.
 *
 * tcp: отправляет HTTP-запрос и ждёт ответ. udp: N датаграмм по одной, каждая ждёт эхо; BURST=1 —
 * три датаграммы одним send и одна 1400 байт. Стек подменён заглушками ниже. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <arpa/inet.h>

#include "proxy.h"
#include "pxdial.h"
#include "dialer.h"
#include "stack.h"
#include "pool.h"

time_t stack_now_s(void) { return time(NULL); }
int stack_run(const struct tun_out *o, const struct dialer *d, stack_ready_fn ready, void *arg) {
    (void)o; (void)d; (void)ready; (void)arg; return 1;
}
int pool_run(const struct tun_out *o, const struct pool_cfg *pc, stack_ready_fn ready, void *arg) {
    (void)o; (void)pc; (void)ready; (void)arg; return 1;
}

/* В run-proxy.sh известен точный ответ приёмника. TCP может разбить его
 * по нескольким чтениям, UDP обязан сохранить каждую границу. */
static const char *expect;
static int g_got, mismatch, is_udp, burst;
static unsigned burst_seen;
static unsigned char reply[8192];
static size_t reply_n;
/* CONE=порт2 (DC_UDP_CONE): сессия без назначения, датаграммы по очереди к двум эхо — у каждого ответа
 * впереди адрес SOCKS5 отправителя, и он обязан быть тем, кому слали. */
static int cone;
static uint16_t cone_want;
static int emit(void *arg, const unsigned char *p, size_t n) {
    (void)arg;
    if (cone) {
        size_t al = dialer_cone_alen(p, n);
        uint16_t port = al ? (uint16_t)(p[al - 2] << 8 | p[al - 1]) : 0;
        if (al != 7 || p[1] != 127 || p[4] != 1 || port != cone_want) {
            printf("  ответ не от того: atyp=%u порт %u, ждали %u\n", n ? p[0] : 0, port, cone_want);
            mismatch = 1;
        }
        if (al) { p += al; n -= al; }
    }
    if (expect && burst) {
        size_t prefix = strlen(expect);
        unsigned bit = 0;
        if (n >= prefix && !memcmp(p, expect, prefix)) {
            const unsigned char *body = p + prefix;
            if (n - prefix == 7 && !memcmp(body, "burst-", 6) && body[6] >= '0' && body[6] <= '2')
                bit = 1u << (body[6] - '0');
            if (n - prefix == 1400) {
                unsigned char big[1400];
                memset(big, 'x', sizeof big);
                if (!memcmp(body, big, sizeof big)) bit = 8;
            }
        }
        if (!bit || (burst_seen & bit)) mismatch = 1;
        burst_seen |= bit;
    } else if (expect && is_udp) {
        char msg[64];
        int len = snprintf(msg, sizeof msg, "%sping-%d", expect, g_got);
        if (len < 0 || (size_t)len >= sizeof msg || n != (size_t)len || memcmp(msg, p, n))
            mismatch = 1;
    } else if (expect) {
        if (n > sizeof reply - reply_n) { mismatch = 1; return -1; }
        memcpy(reply + reply_n, p, n);
        reply_n += n;
        if (!reply_n || reply[reply_n - 1] != '\n') return 0;
        size_t len = strlen(expect);
        if (reply_n <= len || memcmp(reply + reply_n - 1 - len, expect, len) ||
            (reply_n > len + 1 && reply[reply_n - 2 - len] != '\n')) return 0;
    }
    g_got++;
    printf("  ответ %d: %zu байт: %.*s\n", g_got, n, (int)(n > 48 ? 48 : n), p);
    return 0;
}

static int pump(const struct dialer_ops *ops, const struct px_node *n, void *sess, int udp, int ms) {
    struct pollfd p = { .fd = ops->fd(sess), .events = POLLIN };
    if (!ops->has_data(sess) && poll(&p, 1, ms) <= 0) return 0;
    static unsigned char rx[65536];
    const unsigned char *data = NULL;
    size_t got = 0;
    int rr = ops->read(sess, rx, sizeof rx, &data, &got);
    if (rr != 0) { printf("read: rc=%d\n", rr); return -1; }
    if (got && ops->deliver(n, sess, udp, data, got, emit, NULL) != 0) { printf("deliver: конец\n"); return -1; }
    return 0;
}

static int finish(const struct dialer_ops *ops, void *sess, int ok) {
    ops->close(sess);
    free(sess);
    if (expect && (mismatch || !ok)) puts("ответ не совпал");
    return ok && !mismatch ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 5) { fprintf(stderr, "pxprobe <ссылка> <tcp|udp> <адрес> <порт> [N]\n"); return 2; }
    int udp = !strcmp(argv[2], "udp");
    is_udp = udp;
    expect = getenv("PX_EXPECT");
    struct px_node n;
    int rc = px_parse_url(argv[1], &n, 0);
    if (rc) { printf("узел не годен: rc=%d %s\n", rc, n.skip_reason); return 2; }
    const struct dialer_ops *ops = px_dialer_for(n.proto);
    struct flow_key k;
    memset(&k, 0, sizeof k);
    inet_pton(AF_INET, "10.99.1.9", &k.src);
    if (inet_pton(AF_INET, argv[3], &k.dst) != 1) return 2;
    k.sport = 40000;
    k.dport = (uint16_t)atoi(argv[4]);
    int cnt = argc > 5 ? atoi(argv[5]) : 3;
    uint16_t port2 = getenv("CONE") ? (uint16_t)atoi(getenv("CONE")) : 0;
    struct flow_key dk = k;               /* назначение первой датаграммы */
    if (udp && port2) {
        if (!(ops->caps & DC_UDP_CONE)) { printf("дайлер без DC_UDP_CONE\n"); return 2; }
        cone = 1;
        k.dst = 0;
        k.dport = 0;
    }

    void *sess = calloc(1, ops->sess_size);
    if (!sess) return 2;
    ops->clear(sess);
    if (ops->flow_open(&n, sess, &k, udp) != 0) {
        printf("flow_open: отказ\n"); free(sess); return 3;
    }
    if (ops->connect(&n, sess, 10) != 0) {
        printf("connect: отказ\n"); ops->close(sess); free(sess); return 3;
    }

    if (!udp && getenv("UPLOAD")) {
        /* UPLOAD=N: N байт потоком кусками по 16000, как их отдаёт стек (SEND_AGAIN — подождать
         * и повторить тот же кусок, SEND_FATAL — провал); сервер за узлом читает медленно и в
         * конце отвечает «GOT N». Проверяет отправку под давлением: полный буфер сокета. */
        long total = atol(getenv("UPLOAD")), sent = 0;
        static unsigned char chunk[16000];
        memset(chunk, 'u', sizeof chunk);
        while (sent < total) {
            size_t c = total - sent < (long)sizeof chunk ? (size_t)(total - sent) : sizeof chunk;
            int sr = ops->send(&n, sess, &k, 0, chunk, c);
            if (sr == SEND_FATAL) { printf("upload: SEND_FATAL после %ld байт\n", sent); return finish(ops, sess, 0); }
            if (sr == SEND_AGAIN) {
                struct pollfd w = { .fd = ops->fd(sess), .events = POLLOUT };
                poll(&w, 1, 100);
                continue;
            }
            sent += (long)c;
        }
        printf("upload: отправлено %ld\n", sent);
        for (int i = 0; i < 300 && g_got == 0; i++) if (pump(ops, &n, sess, 0, 200) < 0) break;
        return finish(ops, sess, g_got > 0);
    }

    if (!udp) {
        char req[256];
        int rl = snprintf(req, sizeof req, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", argv[3]);
        int sr = ops->send(&n, sess, &k, 0, (unsigned char *)req, (size_t)rl);
        printf("send: rc=%d\n", sr);
        if (sr != SEND_OK) return finish(ops, sess, 0);
        for (int i = 0; i < 50 && g_got == 0; i++) if (pump(ops, &n, sess, 0, 200) < 0) break;
        return finish(ops, sess, g_got > 0);
    }

    if (getenv("BURST")) {
        burst = 1;
        unsigned char fr[4096];
        size_t fn = 0;
        for (int i = 0; i < 3; i++) {
            char msg[32];
            int ml = snprintf(msg, sizeof msg, "burst-%d", i);
            fn += ops->dgram_frame((unsigned char *)msg, (size_t)ml, fr + fn, sizeof fr - fn);
        }
        int sr = ops->send(&n, sess, &k, 1, fr, fn);
        printf("burst send: rc=%d\n", sr);
        if (sr != SEND_OK) return finish(ops, sess, 0);
        unsigned char big[1400], bf[1500];
        memset(big, 'x', sizeof big);
        size_t bn = ops->dgram_frame(big, sizeof big, bf, sizeof bf);
        sr = ops->send(&n, sess, &k, 1, bf, bn);
        printf("big send: rc=%d\n", sr);
        if (sr != SEND_OK) return finish(ops, sess, 0);
        for (int i = 0; i < 60 && g_got < 4; i++) pump(ops, &n, sess, 1, 200);
        return finish(ops, sess, g_got == 4);
    }

    int want = 0;
    for (int d = 0; d < cnt; d++) {
        char msg[32];
        int ml = snprintf(msg, sizeof msg, "ping-%d", d);
        unsigned char fr[64], cm[64];
        if (cone) {
            /* Адрес назначения — в датаграмме; чётные к первому эхо, нечётные ко второму. */
            cone_want = d & 1 ? port2 : dk.dport;
            cm[0] = 1;
            memcpy(cm + 1, &dk.dst, 4);
            cm[5] = (unsigned char)(cone_want >> 8);
            cm[6] = (unsigned char)cone_want;
            memcpy(cm + 7, msg, (size_t)ml);
            memcpy(msg, cm, (size_t)ml + 7);
            ml += 7;
        }
        size_t fn = ops->dgram_frame((unsigned char *)msg, (size_t)ml, fr, sizeof fr);
        if (!fn || ops->send(&n, sess, &k, 1, fr, fn) != SEND_OK) return finish(ops, sess, 0);
        want++;
        for (int i = 0; i < 30 && g_got < want; i++) pump(ops, &n, sess, 1, 100);
    }
    return finish(ops, sess, g_got == cnt && cnt > 0);
}
