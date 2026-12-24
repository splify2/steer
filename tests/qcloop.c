/* QUIC клиент против QUIC-сервера в одном процессе, по настоящему UDP на 127.0.0.1 (шаг 7
 * выпуска 1.10).
 *
 * ЗАЧЕМ. Обёртка src/proto/quic — это ngtcp2 на нашем wolfSSL, и проверить её можно только
 * рукопожатием с живым собеседником: ключи по уровням шифрования, защита заголовков (AES-ECB
 * из user_settings.h), TLS 1.3 wolfSSL с ALPN и SNI, потоки, датаграммы RFC 9221, закрытие. Ни
 * одну из этих частей стенд чистых функций не увидит. Собеседник — та же обёртка в режиме сервера
 * (QC_WITH_SERVER: одно соединение, эхо), что заодно проверяет обе роли одним кодом.
 *
 * Что проверяется:
 *   - рукопожатие с ALPN; эхо потока в 300 КБ с fin и сверкой каждого байта; эхо 40 датаграмм;
 *   - то же с Brutal у клиента (cc_algo BRUTAL из патча ngtcp2) — и что алгоритм действительно
 *     Brutal (stats.brutal);
 *   - проверка сертификата ВКЛЮЧЕНА: свой корень + верное имя — проходит; чужой корень и неверное
 *     имя — рукопожатие срывается; мусор вместо корней и несуществующий файл — отказ qc_open (не
 *     «проверка молча выключена»);
 *   - ALPN не совпал — соединение не устанавливается;
 *   - закрытие клиентом доходит до сервера; мёртвый порт закрывает соединение быстро (ICMP);
 *   - датаграммы: сервер их не принимает — qc_datagram_max() == 0 и отказ QC_ETOOBIG.
 *
 * Нужны wolfSSL и ngtcp2 — поэтому стенд собирает tests/ext-test.sh, а не `make test`.
 *
 *     cc -O2 -w -DQC_WITH_SERVER $(make -s print-inc) -Itests -o build/qcloop tests/qcloop.c \
 *        tests/qcssl_server.c $QUIC_ENGINE_SRC $TLSC_SRC $CRYPTO_SRC <ngtcp2.a> <wolfssl.a> -lpthread   (списки — build/sources.mk)
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include "quic.h"
#include "qccert.h"
#include "unit.h"

#ifdef QC_FAULT_TEST
#include <sys/epoll.h>
#include <sys/random.h>
#include <fcntl.h>
#include <poll.h>
#include <ngtcp2/ngtcp2.h>
/* Снимаем настройки на входе в настоящую библиотеку. */
static ngtcp2_settings settings;
extern __typeof__(ngtcp2_conn_client_new_versioned) __real_ngtcp2_conn_client_new_versioned;
int __wrap_ngtcp2_conn_client_new_versioned(
    ngtcp2_conn **conn, const ngtcp2_cid *dcid, const ngtcp2_cid *scid, const ngtcp2_path *path,
    uint32_t version, int cv, const ngtcp2_callbacks *cb, int sv, const ngtcp2_settings *st,
    int pv, const ngtcp2_transport_params *tp, const ngtcp2_mem *mem, void *ud) {
    settings = *st;
    return __real_ngtcp2_conn_client_new_versioned(conn,dcid,scid,path,version,cv,cb,sv,st,pv,tp,mem,ud);
}
static int no_gso_fd = -1, gso_calls;
extern __typeof__(sendmsg) __real_sendmsg;
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (fd == no_gso_fd && msg->msg_controllen) gso_calls++;
    return __real_sendmsg(fd,msg,flags);
}
static int dg_error, count_filter_buffers;
extern __typeof__(ngtcp2_conn_writev_datagram_versioned) __real_ngtcp2_conn_writev_datagram_versioned;
ngtcp2_ssize __wrap_ngtcp2_conn_writev_datagram_versioned(
    ngtcp2_conn *c, ngtcp2_path *path, int version, ngtcp2_pkt_info *pi,
    uint8_t *d, size_t cap, int *accepted, uint32_t flags, uint64_t id,
    const ngtcp2_vec *v, size_t count, ngtcp2_tstamp ts) {
    if (dg_error) return dg_error;
    return __real_ngtcp2_conn_writev_datagram_versioned(c, path, version, pi, d, cap,
                                                        accepted, flags, id, v, count, ts);
}
static int fail_add, fail_wait, empty_batches;
static int fail_alloc, fail_chunk, fail_large_rx, fail_roots;

static ssize_t broken_roots(void *cookie, char *out, size_t cap) {
    size_t *off = cookie;
    size_t n = sizeof qc_cert_pem - 1 - *off;
    if (!n) { errno = EIO; return -1; }
    if (n > cap) n = cap;
    memcpy(out, qc_cert_pem + *off, n);
    *off += n;
    return (ssize_t)n;
}
FILE *__real_fopen(const char *, const char *);
FILE *__wrap_fopen(const char *path, const char *mode) {
    if (!strcmp(path, "roots-with-read-error")) {
        static size_t off;
        off = 0;
        return fopencookie(&off, "r", (cookie_io_functions_t){.read=broken_roots});
    }
    return __real_fopen(path, mode);
}
void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t n, size_t size) {
    if (fail_alloc && !--fail_alloc) return NULL;
    return __real_calloc(n, size);
}
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (fail_roots && n == (1u << 20) + 1) return NULL;
    if (fail_large_rx && n == (1u << 20)) return NULL;
    if (n == 68 * 1024) count_filter_buffers++;
    if (fail_chunk && n >= 32768 && !--fail_chunk) return NULL;
    return __real_malloc(n);
}
int __real_epoll_ctl(int, int, int, struct epoll_event *);
int __wrap_epoll_ctl(int fd, int op, int sock, struct epoll_event *ev) {
    if (fail_add) { errno = ENOMEM; return -1; }
    return __real_epoll_ctl(fd, op, sock, ev);
}
int __real_epoll_wait(int, struct epoll_event *, int, int);
int __wrap_epoll_wait(int fd, struct epoll_event *ev, int n, int ms) {
    if (fail_wait) { errno = EBADF; return -1; }
    return __real_epoll_wait(fd, ev, n, ms);
}
int __real_recvmmsg(int, struct mmsghdr *, unsigned, int, struct timespec *);
int __wrap_recvmmsg(int fd, struct mmsghdr *mm, unsigned n, int flags, struct timespec *ts) {
    if (empty_batches) {
        --empty_batches;
        for (unsigned i = 0; i < n; ++i) {
            mm[i].msg_len = 0;
            mm[i].msg_hdr.msg_controllen = 0;
            mm[i].msg_hdr.msg_flags = i % 2 ? MSG_TRUNC : 0;
        }
        return (int)n;
    }
    return __real_recvmmsg(fd, mm, n, flags, ts);
}
#endif

#define ALPN "qcecho"
#define STREAM_N (300 * 1000)
#define DG_N 40

static uint64_t ms_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint8_t pat(size_t i) { return (uint8_t)((i * 7 + 3) & 0xff); }

/* ---- сервер стенда: эхо потоков и датаграмм ---------------------------------------------------- */
struct srv {
    struct qc *q;
    int hs, closed, close_reason;
    size_t stream_in, dg_in;
    int nested_tx, small_seen;
};

static void srv_hs(void *u) { ((struct srv *)u)->hs = 1; }
static void srv_stream(void *u, int64_t sid, const uint8_t *d, size_t n, int fin) {
    struct srv *s = u;
    s->stream_in += n;
    struct qc_stats before, after;
    qc_stats_get(s->q, &before);
    /* Буфер потока 1 МиБ, тест шлёт 300 КБ: принимается всё; иначе стенд упал бы в проверке ниже. */
    if (qc_stream_send(s->q, sid, d, n, fin) != (ssize_t)n) s->stream_in = (size_t)-1;
    qc_stats_get(s->q, &after);
    if (after.tx_calls != before.tx_calls) s->nested_tx = 1;
}
static void srv_dg(void *u, const uint8_t *d, size_t n) {
    struct srv *s = u;
    s->dg_in++;
    if (n == 21 && d[0] == 1) s->small_seen = 1;
    struct qc_stats before, after;
    qc_stats_get(s->q, &before);
    (void)qc_datagram_send(s->q, d, n);
    qc_stats_get(s->q, &after);
    if (after.tx_calls != before.tx_calls) s->nested_tx = 1;
}
static void srv_closed(void *u, int reason, const char *why) {
    struct srv *s = u;
    (void)why;
    s->closed = 1;
    s->close_reason = reason;
}

/* ---- клиент стенда ---------------------------------------------------------------------------- */
struct cli {
    struct qc *q;
    int hs, closed, close_reason;
    int64_t sid;
    size_t got, bad;
    int fin;
    int dg_got, dg_bad;
    uint8_t *sendbuf;
    size_t sent;
};

static void cli_hs(void *u) { ((struct cli *)u)->hs = 1; }
static void cli_stream(void *u, int64_t sid, const uint8_t *d, size_t n, int fin) {
    struct cli *c = u;
    (void)sid;
    for (size_t i = 0; i < n; i++)
        if (d[i] != pat(c->got + i)) c->bad++;
    c->got += n;
    if (fin) c->fin = 1;
}
static void cli_dg(void *u, const uint8_t *d, size_t n) {
    struct cli *c = u;
    /* Датаграмма i — n = 1 + i*20 байт, все равны i. */
    if (n == 0 || n > 1 + DG_N * 20 || d[0] >= DG_N || n != (size_t)(1 + d[0] * 20)) c->dg_bad++;
    for (size_t i = 0; i < n; i++) if (d[i] != d[0]) c->dg_bad++;
    c->dg_got++;
}
static void cli_closed(void *u, int reason, const char *why) {
    struct cli *c = u;
    (void)why;
    c->closed = 1;
    c->close_reason = reason;
}

static const struct qc_ops srv_ops = { .on_handshake = srv_hs, .on_stream_data = srv_stream, .on_datagram = srv_dg, .on_closed = srv_closed };
static const struct qc_ops cli_ops = { .on_handshake = cli_hs, .on_stream_data = cli_stream, .on_datagram = cli_dg, .on_closed = cli_closed };

static int start_srv(struct srv *s, size_t dg_max, uint64_t brutal, uint16_t *port) {
    struct qc_srv_cfg sc = {
        .bind_host = "127.0.0.1", .alpn = ALPN,
        .cert_der = qc_cert_der, .cert_n = sizeof qc_cert_der,
        .key_der = qc_key_der, .key_n = sizeof qc_key_der,
        .datagram_max = dg_max, .brutal_bps = brutal,
    };
    memset(s, 0, sizeof *s);
    int rc = qc_listen(&sc, &srv_ops, s, &s->q);
    if (rc == 0) *port = qc_local_port(s->q);
    return rc;
}

static void cfg_default(struct qc_cfg *c, uint16_t port) {
    memset(c, 0, sizeof *c);
    c->host = "127.0.0.1";
    c->port = port;
    c->alpn = ALPN;
    c->sni = "localhost";
    c->ca_pem = (const uint8_t *)qc_cert_pem;
    c->ca_pem_n = sizeof qc_cert_pem - 1;
    c->handshake_ms = 3000;
}

/* Гонять обе стороны, пока cond() не станет истиной или не выйдет время. */
static int pump(struct srv *s, struct cli *c, int (*cond)(struct srv *, struct cli *), unsigned limit_ms) {
    uint64_t end = ms_now() + limit_ms;
    while (ms_now() < end) {
        if (cond(s, c)) return 1;
        if (s->q && !s->closed) qc_run(s->q, 1);
        if (c->q && !c->closed) qc_run(c->q, 1);
    }
    return cond(s, c);
}

static int c_hs(struct srv *s, struct cli *c) { return s->hs && c->hs; }
static int c_closed_any(struct srv *s, struct cli *c) { (void)s; return c->closed; }
static int c_srv_closed(struct srv *s, struct cli *c) { (void)c; return s->closed; }
static int c_echo_done(struct srv *s, struct cli *c) { (void)s; return c->fin && c->dg_got >= DG_N; }

/* Эхо потока и датаграмм на уже установленном соединении. */
static void echo_round(const char *tag, struct srv *s, struct cli *c) {
    char nm[96];
    c->sendbuf = malloc(STREAM_N);
    for (size_t i = 0; i < STREAM_N; i++) c->sendbuf[i] = pat(i);
    int rc = qc_stream_open(c->q, &c->sid);
    snprintf(nm, sizeof nm, "%s: поток открылся", tag);
    check(nm, 0, rc);
    /* Порциями: буфер потока 1 МиБ, но проверяем и путь «принято меньше, чем дали». */
    size_t off = 0;
    uint64_t end = ms_now() + 5000;
    while (off < STREAM_N && ms_now() < end) {
        size_t n = STREAM_N - off > 64 * 1024 ? 64 * 1024 : STREAM_N - off;
        ssize_t w = qc_stream_send(c->q, c->sid, c->sendbuf + off, n, off + n == STREAM_N);
        if (w < 0) break;
        off += (size_t)w;
        qc_run(s->q, 0);
        qc_run(c->q, 0);
    }
    snprintf(nm, sizeof nm, "%s: все 300000 байт приняты в очередь", tag);
    check(nm, STREAM_N, (long)off);
    int dg_rc = 0;
    for (int i = 0; i < DG_N; i++) {
        uint8_t d[1 + DG_N * 20];
        size_t n = (size_t)(1 + i * 20);
        memset(d, i, n);
        int r;
        uint64_t e2 = ms_now() + 2000;
        while ((r = qc_datagram_send(c->q, d, n)) == QC_EAGAIN && ms_now() < e2) {
            qc_run(s->q, 1);
            qc_run(c->q, 1);
        }
        if (r != 0) dg_rc = r;
    }
    snprintf(nm, sizeof nm, "%s: 40 датаграмм в очереди", tag);
    check(nm, 0, dg_rc);
    int ok = pump(s, c, c_echo_done, 10000);
    snprintf(nm, sizeof nm, "%s: эхо потока и 40 датаграмм вернулось", tag);
    check(nm, 1, ok);
    check("эхо не пишет пакет внутри колбэка приёма ngtcp2", 0, s->nested_tx);
    snprintf(nm, sizeof nm, "%s: поток вернулся целиком (300000 байт)", tag);
    check(nm, STREAM_N, (long)c->got);
    snprintf(nm, sizeof nm, "%s: ни одного искажённого байта", tag);
    check(nm, 0, (long)c->bad);
    snprintf(nm, sizeof nm, "%s: fin от сервера дошёл", tag);
    check(nm, 1, c->fin);
    snprintf(nm, sizeof nm, "%s: датаграммы без искажений", tag);
    check(nm, 0, c->dg_bad);
    free(c->sendbuf);
    c->sendbuf = NULL;
}

/* Свободный UDP-порт, на котором никто не слушает: занять и закрыть. */
static uint16_t dead_port(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t l = sizeof a;
    bind(fd, (struct sockaddr *)&a, sizeof a);
    getsockname(fd, (struct sockaddr *)&a, &l);
    close(fd);
    return ntohs(a.sin_port);
}

/* gso/gro: -1 — как есть (что дало ядро), 0 — выключить, 1 — включить (qc_io_force) у ОБЕИХ сторон. */
static void scenario_echo(const char *tag, uint64_t cli_brutal, int gso, int gro) {
    struct srv s;
    struct cli c;
    uint16_t port = 0;
    char nm[96];
    memset(&c, 0, sizeof c);
    int rc = start_srv(&s, 1200, 0, &port);
    snprintf(nm, sizeof nm, "%s: сервер стенда поднялся", tag);
    check(nm, 0, rc);
    if (rc) return;
    struct qc_cfg cfg;
    cfg_default(&cfg, port);
    cfg.datagram_max = 1200;
    cfg.brutal_bps = cli_brutal;
    cfg.no_gso = gso == 0;
    rc = qc_open(&cfg, &cli_ops, &c, &c.q);
    snprintf(nm, sizeof nm, "%s: qc_open", tag);
    check(nm, 0, rc);
    if (rc) { qc_free(s.q); return; }
    if (gso >= 0) {
        if (gro >= 0) qc_io_force(c.q, gso, gro);
        qc_io_force(s.q, gso, gro);
    }
#ifdef QC_FAULT_TEST
    if (!gso && gro < 0) no_gso_fd = qc_fd(c.q);
#endif
    snprintf(nm, sizeof nm, "%s: рукопожатие TLS 1.3 + ALPN + проверка сертификата", tag);
    check(nm, 1, pump(&s, &c, c_hs, 5000));
    snprintf(nm, sizeof nm, "%s: клиент знает, что рукопожатие завершено", tag);
    check(nm, 1, qc_handshake_done(c.q));
    if (c.hs) {
        snprintf(nm, sizeof nm, "%s: stale stream cannot close connection", tag);
        check(nm, QC_ENOSTREAM, qc_stream_send(c.q, 1000000, (const uint8_t *)"x", 1, 0));
        struct qc_stats st;
        qc_stats_get(c.q, &st);
        snprintf(nm, sizeof nm, "%s: алгоритм перегрузки — %s", tag, cli_brutal ? "Brutal" : "не Brutal");
        check(nm, cli_brutal ? 1 : 0, st.brutal);
        snprintf(nm, sizeof nm, "%s: датаграммы разрешены (max > 1000)", tag);
        check(nm, 1, qc_datagram_max(c.q) > 1000);
        echo_round(tag, &s, &c);
        qc_stats_get(c.q, &st);
        snprintf(nm, sizeof nm, "%s: статистика идёт (отправлено > 300 КБ, RTT задан)", tag);
        check(nm, 1, st.bytes_sent > STREAM_N && st.rtt_us > 0);
        /* CUBIC на петле отправляет крупными пачками. У Brutal число пакетов, готовых к
         * одному вызову, зависит от pacing и времени пробуждения runner. Проверяем, что
         * batching действительно сработал, а конкретные границы пачек сверяет qcbatch. */
        snprintf(nm, sizeof nm, "%s: отправка пачками (вызовов %llu на %llu пакетов)", tag,
                 (unsigned long long)st.tx_calls, (unsigned long long)st.pkt_sent);
        check(nm, 1, (cli_brutal ? st.tx_calls : st.tx_calls * 2) < st.pkt_sent);
        snprintf(nm, sizeof nm, "%s: приём пачками (вызовов %llu на %llu пакетов)", tag,
                 (unsigned long long)st.rx_calls, (unsigned long long)st.pkt_recv);
        check(nm, 1, st.rx_calls * 2 < st.pkt_recv);
        /* Закрытие клиентом доходит до сервера. */
        qc_close(c.q, 7);
        snprintf(nm, sizeof nm, "%s: закрытие клиентом — сервер видит (peer)", tag);
        check(nm, 1, pump(&s, &c, c_srv_closed, 3000) && s.close_reason == QC_CLOSE_PEER);
        snprintf(nm, sizeof nm, "%s: клиент получил on_closed (local)", tag);
        check(nm, QC_CLOSE_LOCAL, c.close_reason);
    }
    qc_free(c.q);
    qc_free(s.q);
}

/* want_reason: причина закрытия у клиента; -1 — либо QC_CLOSE_HANDSHAKE, либо QC_CLOSE_PEER (когда
 * отказывает сервер, клиент узнаёт об этом закрытием от него). Сертификат проверяет клиент —
 * там причина обязана быть именно рукопожатием, а не «что-то сломалось». */
static void scenario_fail(const char *name, const char *alpn, const char *sni, const char *ca_pem,
                          size_t ca_n, int expect_open_rc, int want_reason) {
    struct srv s;
    struct cli c;
    uint16_t port = 0;
    memset(&c, 0, sizeof c);
    if (start_srv(&s, 0, 0, &port) != 0) { check(name, 0, 1); return; }
    struct qc_cfg cfg;
    cfg_default(&cfg, port);
    cfg.alpn = alpn;
    cfg.sni = sni;
    if (ca_pem) { cfg.ca_pem = (const uint8_t *)ca_pem; cfg.ca_pem_n = ca_n; }
    int rc = qc_open(&cfg, &cli_ops, &c, &c.q);
    if (expect_open_rc != 0) {
        char nm[128];
        snprintf(nm, sizeof nm, "%s: qc_open отказывает", name);
        check(nm, expect_open_rc, rc);
        qc_free(s.q);
        return;
    }
    if (rc != 0) { check(name, 0, rc); qc_free(s.q); return; }
    pump(&s, &c, c_closed_any, 4000);
    char nm[128];
    snprintf(nm, sizeof nm, "%s: рукопожатие не состоялось", name);
    check(nm, 1, c.closed && !c.hs);
    snprintf(nm, sizeof nm, "%s: причина закрытия", name);
    check(nm, 1, want_reason >= 0 ? c.close_reason == want_reason
                                  : (c.close_reason == QC_CLOSE_HANDSHAKE || c.close_reason == QC_CLOSE_PEER));
    qc_free(c.q);
    qc_free(s.q);
}

/* Крупные датаграммы: всё, что qc_datagram_max() обещает, обязано уйти, а очередь датаграмм не
 * должна застревать — следом идут поток и ещё одна датаграмма. Дефект I-480: датаграмма,
 * не влезавшая в пакет, оставалась головой очереди навсегда, и всё соединение замирало. */
static int c_bigdg_done(struct srv *s, struct cli *c) { (void)s; return c->fin; }

static int small_received(struct srv *s, struct cli *c) { (void)c; return s->small_seen; }

static void scenario_bigdg(void) {
    struct srv s;
    struct cli c;
    uint16_t port = 0;
    char nm[96];
    memset(&c, 0, sizeof c);
    int rc = start_srv(&s, 65535, 0, &port);
    check("крупные датаграммы: сервер поднялся", 0, rc);
    if (rc) return;
    struct qc_cfg cfg;
    cfg_default(&cfg, port);
    cfg.datagram_max = 65535;
    rc = qc_open(&cfg, &cli_ops, &c, &c.q);
    check("крупные датаграммы: qc_open", 0, rc);
    if (rc) { qc_free(s.q); return; }
    check("крупные датаграммы: рукопожатие", 1, pump(&s, &c, c_hs, 5000));
    size_t mx = qc_datagram_max(c.q);
    static uint8_t d[4096];
    memset(d, 0x5a, sizeof d);
    int sent = 0;
    for (size_t n = mx > 80 ? mx - 80 : 1; n <= mx + 100 && n <= sizeof d; n += 4) {
        int r = qc_datagram_send(c.q, d, n);
        if (r == 0) sent++;
        else if (r != QC_ETOOBIG) check("крупные датаграммы: отказ только QC_ETOOBIG", 0, r);
        qc_run(s.q, 0);
        qc_run(c.q, 0);
    }
    pump(&s, &c, c_closed_any, 800);
    size_t got_before = s.dg_in;
    snprintf(nm, sizeof nm, "крупные датаграммы: дошла хотя бы одна из %d (max=%zu)", sent, mx);
    check(nm, 1, got_before > 0);
    /* Очередь жива: поток эхом и маленькая датаграмма. */
    c.sendbuf = malloc(STREAM_N);
    for (size_t i = 0; i < STREAM_N; i++) c.sendbuf[i] = pat(i);
    int64_t sid = 0;
    check("крупные датаграммы: поток открылся", 0, qc_stream_open(c.q, &sid));
    check("крупные датаграммы: поток принят", 1000, qc_stream_send(c.q, sid, c.sendbuf, 1000, 1));
    uint8_t small[21];
    memset(small, 1, sizeof small);
    check("крупные датаграммы: малая датаграмма принята", 0, qc_datagram_send(c.q, small, sizeof small));
    check("крупные датаграммы: после них эхо потока вернулось (соединение не замерло)", 1,
          pump(&s, &c, c_bigdg_done, 3000));
    /* FIN потока может опередить отправку датаграммы по таймеру пейсинга.
     * Ждём именно её: прирост счётчика мог дать и запоздавший большой пакет. */
    check("крупные датаграммы: после них дошла и малая", 1, pump(&s, &c, small_received, 3000));
    free(c.sendbuf);
    qc_free(c.q);
    qc_free(s.q);
}

static void close_on_hs(void *u) {
    struct cli *c = u;
    struct qc_stats before, after;
    qc_stats_get(c->q, &before);
    qc_close(c->q, 7);
    qc_stats_get(c->q, &after);
    check("CONNECTION_CLOSE отправляется после выхода из колбэка", 1, before.tx_calls == after.tx_calls);
}

#ifdef QC_FAULT_TEST
/* До первого PTO успеваем проверить несколько смен порта без пауз и без
 * зависимости от генератора. Оба сокета слушаем через внешний poll. */
static int hop_fds[16], hop_count, hop_fail, hop_rx;
static int hop_delay, hop_random = -1;
extern __typeof__(clock_gettime) __real_clock_gettime;
int __wrap_clock_gettime(clockid_t id, struct timespec *t) {
    int rc = __real_clock_gettime(id,t);
    if (!rc && id == CLOCK_MONOTONIC) {
        t->tv_nsec += hop_delay * 1000000L;
        if (t->tv_nsec >= 1000000000L) { t->tv_sec++; t->tv_nsec -= 1000000000L; }
    }
    return rc;
}
extern __typeof__(getrandom) __real_getrandom;
ssize_t __wrap_getrandom(void *p, size_t n, unsigned flags) {
    if (hop_random < 0 || n != 4) return __real_getrandom(p,n,flags);
    uint32_t v = (uint32_t)hop_random;
    memcpy(p,&v,sizeof v);
    return sizeof v;
}
static int prepare_hop(void *ctx, int fd) {
    (void)ctx;
    if (hop_count < 16) hop_fds[hop_count++] = fd;
    return hop_fail;
}
static size_t read_hop(void *ctx, uint8_t *dst, const uint8_t *d, size_t n) {
    (void)ctx; (void)dst;
    if (n == 1 && *d == 42) hop_rx++;
    return 0;
}
static int hop_port(int fd) {
    struct sockaddr_in a;
    socklen_t len = sizeof a;
    return getsockname(fd,(struct sockaddr *)&a,&len) ? -1 : ntohs(a.sin_port);
}
static void test_hop(void) {
    struct srv s;
    struct cli c = {0};
    struct qc_cfg cfg;
    uint16_t port;
    if (start_srv(&s,0,0,&port)) exit(1);
    cfg_default(&cfg,port);
    cfg.hop_n = 1;
    cfg.hop[0] = cfg.hop[1] = port;
    cfg.hop_ms = 80;
    cfg.hop_max_ms = 160;
    cfg.hop_rebind = 1;
    cfg.filter = &(struct qc_filter){.rx=read_hop};
    qc_set_socket_prepare(prepare_hop,NULL);
    hop_random = 0;
    if (qc_open(&cfg,&cli_ops,&c,&c.q)) exit(1);
    struct pollfd watch = {.fd=qc_fd(c.q),.events=POLLIN};
    int old = hop_port(hop_fds[0]);
    check("прыжок входит в срок ожидания QUIC", 1, qc_timeout_ms(c.q) <= 80);
    hop_random = 80;
    hop_delay = 85;
    qc_on_timer(c.q);
    check("таймер меняет сокет без отправки", 2, hop_count);
    check("новый локальный порт", 1, hop_count == 2 && hop_port(hop_fds[1]) > 0 && hop_port(hop_fds[1]) != old);
    check("дескриптор ожидания постоянный", watch.fd, qc_fd(c.q));
    struct sockaddr_in a = {.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK),.sin_port=htons(old)};
    if (sendto(qc_fd(s.q),"*",1,0,(struct sockaddr *)&a,sizeof a) != 1) exit(1);
    check("предыдущий порт будит внешний цикл", 1, poll(&watch,1,100));
    qc_on_readable(c.q);
    check("поздний пакет принят один раз", 1, hop_rx);
    check("готовность снята", 0, poll(&watch,1,0));
    hop_delay = 180;
    qc_on_timer(c.q);
    check("второй период длиннее первого", 2, hop_count);
    hop_delay = 250;
    hop_random = 0;
    qc_on_timer(c.q);
    check("второй прыжок", 3, hop_count);
    check("первый сокет больше не нужен", -1, hop_port(hop_fds[0]));
    hop_fail = 1;
    hop_delay = 335;
    qc_on_timer(c.q);
    check("третий интервал снова короткий", 4, hop_count);
    check("отказ подготовки сохраняет текущий сокет", 1,
          hop_count == 4 && hop_port(hop_fds[2]) > 0 && hop_port(hop_fds[3]) == -1);
    hop_fail = 0;
    fail_add = 1;
    hop_delay = 420;
    qc_on_timer(c.q);
    fail_add = 0;
    check("отказ epoll пропускает прыжок без утечки", 1,
          hop_count == 5 && hop_port(hop_fds[2]) > 0 && hop_port(hop_fds[4]) == -1);
    hop_delay = 505;
    qc_run(c.q,0);
    check("следующая попытка из qc_run", 6, hop_count);
    qc_free(c.q);
    for (int i = 0; i < hop_count; ++i) check("сокет закрыт", -1, fcntl(hop_fds[i],F_GETFD));
    check("дескриптор ожидания закрыт", -1, fcntl(watch.fd,F_GETFD));
    hop_random = -1;
    hop_delay = 0;
    qc_set_socket_prepare(NULL,NULL);
    cfg.hop_max_ms = 1;
    check("перевёрнутый диапазон интервалов", QC_EINVAL, qc_open(&cfg,&cli_ops,&c,&c.q));
    qc_free(c.q);
    qc_free(s.q);
}
#endif

int main(void) {
#ifdef QC_FAULT_TEST
    test_hop();
    {
        struct srv s;
        struct cli c = {0};
        struct qc_cfg cfg;
        uint16_t port;
        if (start_srv(&s, 65535, 0, &port)) return 1;
        cfg_default(&cfg,port);
        cfg.max_data = cfg.max_stream_data = 16384;
        cfg.max_window = 20u << 20;
        cfg.max_stream_window = 8u << 20;
        cfg.reno = cfg.no_pmtud = 1;
        cfg.datagram_max = 1500;
        if (qc_open(&cfg,&cli_ops,&c,&c.q)) return 1;
        check("ngtcp2: потолок окна соединения", 20u << 20, settings.max_window);
        check("ngtcp2: потолок окна потока", 8u << 20, settings.max_stream_window);
        check("ngtcp2: Reno", NGTCP2_CC_ALGO_RENO, settings.cc_algo);
        check("ngtcp2: отключение проб MTU", 1, settings.no_pmtud);
        check("рукопожатие с Reno", 1, pump(&s,&c,c_hs,3000));
        check("без PMTU размер пути остаётся 1200", 1156, qc_datagram_max(c.q));
        qc_free(c.q);
        cfg.max_window = 16383;
        check("потолок меньше начального окна", QC_EINVAL, qc_open(&cfg,&cli_ops,&c,&c.q));
        qc_free(c.q);
        cfg.max_window = 0;
        cfg.max_stream_window = UINT64_MAX;
        check("потолок больше целого QUIC", QC_EINVAL, qc_open(&cfg,&cli_ops,&c,&c.q));
        qc_free(c.q);
        qc_free(s.q);
    }
    {
        struct srv s;
        struct cli c = {0};
        struct qc_cfg cfg;
        uint16_t port;
        if (start_srv(&s, 1200, 0, &port)) return 1;
        cfg_default(&cfg, port);
        cfg.datagram_max = 1200;
        count_filter_buffers = 0;
        if (qc_open(&cfg, &cli_ops, &c, &c.q) || !pump(&s, &c, c_hs, 5000)) return 1;
        check("без фильтра не выделяем 68 КиБ под его результат", 0, count_filter_buffers);
        int64_t sid;
        if (qc_stream_open_uni(c.q, &sid) || qc_stream_open(c.q, &sid)) return 1;
        fail_alloc = 1;
        check("не хватило памяти на однонаправленный поток", QC_ENOMEM, qc_stream_open_uni(c.q, &sid));
        check("отказ не расходует номер управляющего потока", 1, !qc_stream_open_uni(c.q, &sid) && sid == 6);
        fail_alloc = 1;
        check("не хватило памяти на двунаправленный поток", QC_ENOMEM, qc_stream_open(c.q, &sid));
        check("отказ не расходует номер потока", 1, !qc_stream_open(c.q, &sid) && sid == 4);
        static uint8_t data[65536];
        for (size_t i = 0; i < sizeof data; ++i) data[i] = pat(i);
        fail_chunk = 2;
        ssize_t sent = qc_stream_send(c.q, sid, data, sizeof data, 1);
        check("ошибка второго блока: принято ровно столько, сколько в очереди", 1,
              sent > 0 && sent < (ssize_t)sizeof data && qc_stream_buffered(c.q, sid) == (size_t)sent);
        if (sent > 0 && sent < (ssize_t)sizeof data) {
            check("досылка хвоста с FIN после отказа", 1,
                  qc_stream_send(c.q, sid, data + sent, sizeof data - sent, 1) == (ssize_t)sizeof data - sent &&
                  pump(&s, &c, c_bigdg_done, 3000) && c.got == sizeof data && !c.bad);
        }
        check("после FIN места для записи нет", 0, qc_stream_room(c.q, sid));
        check("у неизвестного потока места для записи нет", 0, qc_stream_room(c.q, 4000));
        dg_error = NGTCP2_ERR_INVALID_ARGUMENT;
        check("размер датаграммы изменился, соединение живо", 1,
              !qc_datagram_send(c.q, data, 32) && !c.closed);
        dg_error = NGTCP2_ERR_NOMEM;
        check("ошибка ngtcp2 при отправке датаграммы закрывает соединение", QC_ECLOSED,
              qc_datagram_send(c.q, data, 32));
        check("закрытие сообщено приложению", 1, c.closed);
        check("закрытое соединение не обещает места для датаграмм", 0, qc_datagram_max(c.q));
        dg_error = 0;
        qc_free(c.q);
        qc_free(s.q);
    }
#endif
    {
        struct srv s;
        struct cli c = {0};
        struct qc_cfg cfg;
        struct qc_ops ops = cli_ops;
        ops.on_handshake = close_on_hs;
        uint16_t port;
        if (start_srv(&s, 0, 0, &port)) return 1;
        cfg_default(&cfg, port);
        if (qc_open(&cfg, &ops, &c, &c.q)) return 1;
        check("закрытие из колбэка дошло до сервера", 1,
              pump(&s, &c, c_srv_closed, 3000) && c.closed && s.close_reason == QC_CLOSE_PEER);
        qc_free(c.q);
        qc_free(s.q);
    }
    {
        struct srv s;
        struct cli c = {0};
        struct qc_cfg cfg;
        uint16_t port;
        if (start_srv(&s, 0, 0, &port)) return 1;
        cfg_default(&cfg, port);
        cfg.handshake_ms = 10;
        if (qc_open(&cfg, &cli_ops, &c, &c.q)) return 1;
        struct sockaddr_in addr;
        socklen_t len = sizeof addr;
        if (getsockname(qc_fd(c.q), (struct sockaddr *)&addr, &len) ||
            sendto(qc_fd(s.q), "", 0, 0, (struct sockaddr *)&addr, len)) return 1;
        usleep(30000);
        qc_run(c.q, 0);
        check("готовность сокета не отодвигает срок рукопожатия", 1,
              c.closed && c.close_reason == QC_CLOSE_HANDSHAKE);
        qc_free(c.q);
        qc_free(s.q);
    }
#ifdef QC_FAULT_TEST
    {
        struct srv s;
        uint16_t port;
        if (start_srv(&s, 0, 0, &port)) return 1;
        fail_add = 1;
        check("epoll_ctl: ошибка регистрации", QC_ESOCK, qc_run(s.q, 0));
        check("epoll_ctl: повторная регистрация после отказа", QC_ESOCK, qc_run(s.q, 0));
        fail_add = 0;
        fail_wait = 1;
        check("epoll_wait: ошибка ожидания", QC_ESOCK, qc_run(s.q, 0));
        fail_wait = 0;
        qc_io_force(s.q, 0, 0);
        empty_batches = 12;
        qc_on_readable(s.q);
        check("пустые и обрезанные пакеты тоже расходуют лимит приёма", 4, empty_batches);
        empty_batches = 0;
        qc_free(s.q);
    }
    {
        struct qc_tls *tls = qc_tls_new(0,NULL,0,"roots-with-read-error");
        check("ошибка чтения после целого сертификата замечена", 1, tls == NULL);
        qc_tls_free(tls);
        char name[] = "/tmp/qcloop-roots.XXXXXX";
        int fd = mkstemp(name);
        if (fd < 0 || write(fd,qc_cert_pem,sizeof qc_cert_pem-1) != sizeof qc_cert_pem-1) return 1;
        close(fd);
        fail_roots = 1;
        tls = qc_tls_new(0,NULL,0,name);
        fail_roots = 0;
        unlink(name);
        check("короткий файл корней не требует мегабайта", 1, tls != NULL);
        qc_tls_free(tls);
    }
    scenario_echo("запрет GSO в настройках", 0, 0, -1);
    check("с no_gso не запрашиваем UDP_SEGMENT", 0, gso_calls);
    no_gso_fd = -1;
    fail_large_rx = 1;
    scenario_echo("GRO при нехватке памяти", 0, 1, 1);
    fail_large_rx = 0;
#endif
    scenario_echo("CUBIC", 0, -1, -1);
    scenario_echo("Brutal", 50u * 1000 * 1000, -1, -1);
    /* Запасные пути ввода-вывода: без GSO — sendmmsg, без GRO — recvmmsg, без обоих; с GRO принудительно. */
    scenario_echo("CUBIC без GSO", 0, 0, 1);
    scenario_echo("CUBIC без GRO", 0, 1, 0);
    scenario_echo("CUBIC без GSO и GRO", 0, 0, 0);
    scenario_echo("Brutal с GSO и GRO", 50u * 1000 * 1000, 1, 1);
    scenario_bigdg();

    /* Проверка сертификата. */
    scenario_fail("чужой корень", ALPN, "localhost", qc_other_pem, sizeof qc_other_pem - 1, 0, QC_CLOSE_HANDSHAKE);
    scenario_fail("неверное имя", ALPN, "example.org", NULL, 0, 0, QC_CLOSE_HANDSHAKE);
    scenario_fail("ALPN не совпал", "other", "localhost", NULL, 0, 0, -1);
    scenario_fail("мусор вместо корней", ALPN, "localhost", "not a pem", 9, QC_ETLS, 0);
    {
        struct cli c;
        struct qc_cfg cfg;
        memset(&c, 0, sizeof c);
        cfg_default(&cfg, 4433);
        cfg.ca_pem = NULL;
        cfg.ca_file = "/nonexistent/ca-bundle.crt";
        check("нет файла корней: qc_open отказывает (не «без проверки»)", QC_ETLS,
              qc_open(&cfg, &cli_ops, &c, &c.q));
    }

    /* Мёртвый порт: ICMP «порт закрыт» закрывает соединение быстро, не по таймауту рукопожатия. */
    {
        struct cli c;
        struct srv s = { 0 };
        struct qc_cfg cfg;
        memset(&c, 0, sizeof c);
        cfg_default(&cfg, dead_port());
        cfg.handshake_ms = 20000;
        int rc = qc_open(&cfg, &cli_ops, &c, &c.q);
        check("мёртвый порт: qc_open", 0, rc);
        uint64_t t0 = ms_now();
        pump(&s, &c, c_closed_any, 3000);
        check("мёртвый порт: соединение закрыто быстро (< 2 с)", 1, c.closed && ms_now() - t0 < 2000);
        qc_free(c.q);
    }

    /* Сервер разрешил датаграммы, клиент выключил. */
    {
        struct srv s;
        struct cli c = {0};
        struct qc_cfg cfg;
        uint16_t port;
        if (start_srv(&s, 1200, 0, &port)) return 1;
        cfg_default(&cfg, port);
        cfg.datagram_max = 0;
        if (qc_open(&cfg, &cli_ops, &c, &c.q) || !pump(&s, &c, c_hs, 5000)) return 1;
        check("клиент отключил датаграммы", 0, qc_datagram_max(c.q));
        check("локальный запрет отправки", QC_ETOOBIG, qc_datagram_send(c.q, (const uint8_t *)"x", 1));
        qc_free(c.q);
        qc_free(s.q);
    }
    /* Сервер без датаграмм. */
    {
        struct srv s;
        struct cli c;
        uint16_t port = 0;
        memset(&c, 0, sizeof c);
        start_srv(&s, 0, 0, &port);
        struct qc_cfg cfg;
        cfg_default(&cfg, port);
        qc_open(&cfg, &cli_ops, &c, &c.q);
        pump(&s, &c, c_hs, 5000);
        uint8_t d[10] = { 0 };
        check("сервер без датаграмм: qc_datagram_max() == 0", 0, (long)qc_datagram_max(c.q));
        check("сервер без датаграмм: пустая тоже не уходит", QC_ETOOBIG, qc_datagram_send(c.q, d, 0));
        check("сервер без датаграмм: отправка — QC_ETOOBIG", QC_ETOOBIG, qc_datagram_send(c.q, d, sizeof d));
        qc_free(c.q);
        qc_free(s.q);
    }
    return unit_done("qcloop");
}
