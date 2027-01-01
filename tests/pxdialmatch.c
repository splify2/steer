/* Дайлеры steer-proxy без сети и криптографии: trojan (разбор UDP вниз) и http (CONNECT) через
 * таблицы dialer_ops, как их зовёт стек. Транспорт подменён заглушками ниже: запись копится в
 * буфер, чтение отдаёт заготовленный ответ сервера. Провод против настоящего сервера — run-proxy.sh. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "proxy.h"
#include "pxdial.h"
#include "pool.h"
#include "pxwire.h"
#include "scrypto.h"
#include "unit.h"

/* ---- заглушки ------------------------------------------------------------------------------ */

static unsigned char g_tx[65536];
static size_t g_tx_n;
/* Окно отправки подменного транспорта (как у HTTP/2): g_win < 0 — предела нет, иначе запись сверх
 * g_win байт с g_win_base отвечает H2_EWINDOW целиком. */
static long g_win = -1;
static size_t g_win_base;
static unsigned g_body_seals;           /* запечатанных кусков тела (AEAD без aad) */
static unsigned g_opens;                /* вызовов расшифровки AEAD */
static unsigned g_last_open_cnt;
static long g_first_cnt = -1;           /* счётчик первого запечатанного куска */
static const unsigned char *g_rx;    /* ответ сервера: отдаётся кусками по g_rx_chunk */
static size_t g_rx_n, g_rx_off, g_rx_chunk = 4096;

time_t stack_now_s(void) { return time(NULL); }
static int probe_window;
static int g_opens_n, g_answer_at, g_open_fail;
static const char *g_answer = "HTTP";
const char *transport_strerror(int rc) { (void)rc; return "?"; }
int pool_run(const struct tun_out *o, const struct pool_cfg *pc, stack_ready_fn ready, void *arg) {
    (void)o; (void)pc; (void)ready; (void)arg;
    abort();
}
int transport_open(struct transport *t, const struct tr_node *n, int timeout_s) {
    (void)n; (void)timeout_s; t->link.fd = 99;
    g_opens_n++;
    if (g_open_fail) return TR_EIO;
    if (g_answer_at && g_opens_n == g_answer_at) { /* ответит только эта связь */
        g_tx_n = g_rx_off = 0;
        g_rx = (const unsigned char *)g_answer;
        g_rx_n = strlen(g_answer);
    }
    return 0;
}
int transport_write(struct transport *t, const unsigned char *d, size_t n) {
    (void)t;
    if (g_win >= 0 && (long)(g_tx_n - g_win_base + n) > g_win) return H2_EWINDOW;
    if (g_tx_n + n > sizeof g_tx) return TR_EIO;
    memcpy(g_tx + g_tx_n, d, n); g_tx_n += n;
    return 0;
}
long transport_room(struct transport *t) {
    (void)t;
    if (g_win < 0) return -1;
    long r = g_win - (long)(g_tx_n - g_win_base);
    return r > 0 ? r : 0;
}
void transport_live(struct transport *t) { (void)t; }
size_t transport_out_pending(const struct transport *t) { (void)t; return 0; }
int transport_out_flush(struct transport *t) { (void)t; return 0; }
int transport_read(struct transport *t, unsigned char *d, size_t cap, size_t *got) {
    (void)t;
    if (probe_window) {
        if (g_win == 0) { /* WINDOW_UPDATE без данных приложения */
            *got = 0;
            g_win = -1;
            return 0;
        }
        if (!g_tx_n) return TR_ECLOSED;
    }
    size_t k = g_rx_n - g_rx_off;
    if (!k) return TR_ECLOSED;
    if (k > g_rx_chunk) k = g_rx_chunk;
    if (k > cap) k = cap;
    memcpy(d, g_rx + g_rx_off, k); g_rx_off += k; *got = k;
    return 0;
}
int transport_read_zc(struct transport *t, unsigned char *buf, size_t cap,
                      const unsigned char **data, size_t *got) {
    *data = buf; *got = 0;
    return transport_read(t, buf, cap, got);
}
int transport_has_data(const struct transport *t) { (void)t; return 0; }
void transport_moved(struct transport *t) { (void)t; }
void transport_close(struct transport *t) { t->link.fd = -1; }
static int g_hash_fail;
int sc_hash(enum sc_hash h, const void *d, size_t n, unsigned char *out) {
    if (g_hash_fail) return SC_ECRYPTO;
    (void)h; (void)d; (void)n; memset(out, 0xab, h == SC_MD5 ? 16 : h == SC_SHA224 ? 28 : 32); return 0;
}
/* vmess: вызовы scrypto — заглушки; g_shake_fail — отказ SHAKE128. */
static int g_shake_fail;
enum { F_OKAY, F_SEAL, F_SHAKE, F_KEY, F_MD5, F_KDF, F_AES };
static int g_fault;
size_t sc_aead_key_len(enum sc_aead_alg a) { return a == SC_AES128_GCM ? 16 : 32; }
int sc_aead_setkey(struct sc_aead *k, enum sc_aead_alg a, const unsigned char *key) {
    if (g_fault == F_KEY) return SC_ECRYPTO;
    (void)key; k->alg = (int)a; return 0;
}
void sc_aead_free(struct sc_aead *k) { k->alg = 0; }
int sc_aead_seal(struct sc_aead *k, const unsigned char nonce[12], const void *aad, size_t aad_n,
                 unsigned char *buf, size_t n, unsigned char tag[16]) {
    (void)k; (void)aad_n; (void)buf; (void)n;
    if (!aad) {
        if (g_fault == F_SEAL) return SC_ECRYPTO;
        if (g_first_cnt < 0) g_first_cnt = (nonce[0] << 8) | nonce[1];
        g_body_seals++;
    }
    memset(tag, 0, 16); return 0;
}
int sc_aead_open(struct sc_aead *k, const unsigned char nonce[12], const void *aad, size_t aad_n,
                 unsigned char *buf, size_t n, const unsigned char tag[16]) {
    (void)k; (void)aad; (void)aad_n; (void)buf; (void)n; (void)tag;
    g_opens++;
    g_last_open_cnt = (nonce[0] << 8) | nonce[1];
    return 0;
}
int sc_shake128_init(struct sc_shake *s, const void *in, size_t n) {
    (void)in; (void)n; s->ready = !g_shake_fail; return g_shake_fail ? SC_ECRYPTO : 0;
}
int sc_shake128_read(struct sc_shake *s, unsigned char *out, size_t n) {
    memset(out, 0, n);
    return !s->ready || g_fault == F_SHAKE ? SC_EINVAL : 0;
}
void sc_shake128_free(struct sc_shake *s) { s->ready = 0; }
int sc_hash_init(struct sc_hash_ctx *c, enum sc_hash h) {
    (void)c; (void)h; return g_fault == F_MD5 ? SC_ECRYPTO : 0;
}
int sc_hash_update(struct sc_hash_ctx *c, const void *d, size_t n) {
    (void)c; (void)d; (void)n; return 0;
}
int sc_hash_final(struct sc_hash_ctx *c, unsigned char *out) {
    (void)c; memset(out, 1, 16); return 0;
}
void sc_hash_free(struct sc_hash_ctx *c) { (void)c; }
int sc_hmac(enum sc_hash h, const void *key, size_t kn, const void *msg, size_t n, unsigned char *out) {
    (void)h; (void)key; (void)kn; (void)msg; (void)n;
    memset(out, 1, 32); return g_fault == F_KDF ? SC_ECRYPTO : 0;
}
int sc_aes_block(const unsigned char *key, size_t kn, int dec, const unsigned char in[16], unsigned char out[16]) {
    (void)key; (void)kn; (void)dec; memcpy(out, in, 16); return g_fault == F_AES ? SC_ECRYPTO : 0;
}
int sc_hkdf(enum sc_hash h, const void *salt, size_t sn, const void *ikm, size_t kn,
            const void *info, size_t in, unsigned char *out, size_t n) {
    (void)h; (void)salt; (void)sn; (void)ikm; (void)kn; (void)info; (void)in; memset(out, 2, n); return 0;
}
void sc_blake3_hash(unsigned char out[32], const void *in, size_t n) {
    (void)in; (void)n; memset(out, 3, 32);
}
void sc_blake3_derive_key(unsigned char *out, size_t n, const void *ctx, size_t cn, const void *m, size_t mn) {
    (void)ctx; (void)cn; (void)m; (void)mn; memset(out, 4, n);
}
/* UDP-сокет узла: g_udp_fd < 0 — не открывается; иначе подменный дескриптор, на который send() ниже
 * не пишет, а считает вызовы и в g_udp_eagain-й по счёту отвечает EAGAIN (0 — никогда). */
#define FAKE_UDP_FD 77
static int g_udp_fd = -1;
static int g_udp_calls, g_udp_eagain, g_udp_sent;
static size_t g_udp_last;               /* длина последнего пакета, ушедшего в подменный сокет */
int tr_dial_udp(const char *host, uint16_t port) { (void)host; (void)port; return g_udp_fd; }
/* Голый TCP socks: tr_dial отдаёт свой конец сокетной пары, чужой стенд заполняет ответами заранее. */
static int g_tcp_fd = -1;
int tr_dial(const char *host, uint16_t port, int timeout_s) { (void)host; (void)port; (void)timeout_s; return g_tcp_fd; }
ssize_t send(int fd, const void *buf, size_t n, int flags) {
    if (fd != FAKE_UDP_FD) return syscall(SYS_sendto, fd, buf, n, flags, NULL, 0);
    g_udp_calls++;
    if (g_udp_eagain && g_udp_calls == g_udp_eagain) { errno = EAGAIN; return -1; }
    g_udp_sent++;
    g_udp_last = n;
    return (ssize_t)n;
}

static unsigned char g_em[70000];
static size_t g_em_n, g_em_calls;
static int emit(void *arg, const unsigned char *p, size_t n) {
    (void)arg;
    if (g_em_n + n <= sizeof g_em) { memcpy(g_em + g_em_n, p, n); g_em_n += n; }
    g_em_calls++;
    return 0;
}

static void feed_reset(const unsigned char *rx, size_t n) {
    g_rx = rx; g_rx_n = n; g_rx_off = 0; g_tx_n = 0; g_em_n = 0; g_em_calls = 0;
}

/* ---- trojan: UDP вниз ---------------------------------------------------------------------- */

static void trojan_deliver_bytes(const unsigned char *pkt, size_t n, size_t step) {
    const struct dialer_ops *ops = &proxy_trojan_dialer;
    struct px_node node; memset(&node, 0, sizeof node);
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&node, sess, &k, 1);
    feed_reset(NULL, 0);
    for (size_t o = 0; o < n; o += step)
        ops->deliver(&node, sess, 1, pkt + o, n - o < step ? n - o : step, emit, NULL);
    ops->close(sess);
    free(sess);
}

static void test_trojan_udp(void) {
    {
        const struct dialer_ops *ops = &proxy_trojan_dialer;
        struct px_node node = {0};
        struct flow_key k = { .v6 = 1, .dport = 53 };
        void *s = calloc(1, ops->sess_size);
        ops->clear(s);
        g_hash_fail = 1;
        check("trojan: отказ SHA224", 1, ops->flow_open(&node, s, &k, 1) != 0);
        g_hash_fail = 0;
        ops->flow_open(&node, s, &k, 1);
        static unsigned char big[TUNNEL_BUF + 1];
        feed_reset(NULL, 0);
        g_win = 0; g_win_base = 0;
        check("trojan: окно меньше заголовка", SEND_AGAIN, ops->send(&node, s, &k, 0, big, sizeof big));
        g_win = 80;
        check("trojan: окно только на заголовок", SEND_AGAIN, ops->send(&node, s, &k, 0, big, sizeof big));
        g_win = -1;
        check("trojan: повтор без второго заголовка", 1,
              ops->send(&node, s, &k, 0, big, sizeof big) == SEND_OK && g_tx_n == 80 + sizeof big);
        ops->close(s);
        ops->clear(s);
        ops->flow_open(&node, s, &k, 1);
        static unsigned char batch[20 * 1002];
        for (size_t i = 0; i < sizeof batch; i += 1002) { batch[i] = 3; batch[i+1] = 232; }
        feed_reset(NULL, 0);
        g_win = -1;
        check("trojan: обрамление всех датаграмм пачки", 1,
              ops->send(&node, s, &k, 1, batch, sizeof batch) == SEND_OK && g_tx_n == 80 + 20 * 1023);
        unsigned char pkt[12] = {1,0,0,0,0,0,0,0,0,'\r','\n','x'};
        ops->deliver(&node, s, 1, pkt, 11, emit, NULL);
        check("trojan: пустая датаграмма без ожидания следующей", 1, (long)g_em_calls);
        pkt[8] = 1;
        pkt[10] = 'x';
        ops->deliver(&node, s, 1, pkt, 10, emit, NULL);
        check("trojan: ошибка CRLF на границе чтений", -1, ops->deliver(&node, s, 1, pkt + 10, 2, emit, NULL));
        ops->close(s); free(s);
    }
    /* Ответ с адресом-именем (ATYP 3): [3][len][имя][порт][длина(2)][CRLF][данные]. */
    static const unsigned char dom[] = {
        3, 11, 'e','x','a','m','p','l','e','.','c','o','m', 0x00, 0x35,
        0x00, 0x04, '\r', '\n', 'p','o','n','g',
        1, 1, 2, 3, 4, 0x00, 0x35, 0x00, 0x02, '\r', '\n', 'o','k',
    };
    trojan_deliver_bytes(dom, sizeof dom, sizeof dom);
    check("trojan udp: адрес-имя, затем IPv4 — две датаграммы", 2, (long)g_em_calls);
    check("trojan udp: нагрузка «pongok»", 1, g_em_n == 6 && !memcmp(g_em, "pongok", 6));
    /* Неизвестный ATYP — поток UDP уже не разобрать: соединению конец, а не тихий сдвиг. */
    {
        const struct dialer_ops *ops = &proxy_trojan_dialer;
        struct px_node node; memset(&node, 0, sizeof node);
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
        ops->flow_open(&node, sess, &k, 1);
        static const unsigned char bad[] = { 9, 0, 0, 0, 0, 0, 0, 0x00, 0x02, '\r', '\n', 'x', 'y' };
        check("trojan udp: неизвестный ATYP — конец соединения", -1,
              ops->deliver(&node, sess, 1, bad, sizeof bad, emit, NULL));
        free(sess);
    }
    trojan_deliver_bytes(dom, sizeof dom, 1);
    check("trojan udp: адрес-имя по байту — две датаграммы", 2, (long)g_em_calls);
    check("trojan udp: по байту — нагрузка «pongok»", 1, g_em_n == 6 && !memcmp(g_em, "pongok", 6));
}

/* ---- http CONNECT ------------------------------------------------------------------------- */

static void http_node(struct px_node *n, const char *user, const char *pass) {
    memset(n, 0, sizeof *n);
    n->proto = PX_HTTP;
    snprintf(n->user, sizeof n->user, "%s", user);
    snprintf(n->pass, sizeof n->pass, "%s", pass);
}

static int http_connect_with(const struct px_node *n, const char *resp, size_t resp_n, void **sessp) {
    const struct dialer_ops *ops = &proxy_http_dialer;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    inet_pton(AF_INET, "1.2.3.4", &k.dst); k.dport = 443;
    ops->flow_open(n, sess, &k, 0);
    feed_reset((const unsigned char *)resp, resp_n);
    int rc = ops->connect(n, sess, 2);
    if (sessp) *sessp = sess; else free(sess);
    return rc;
}

static void test_http_long_auth(void) {
    /* Имя и пароль наибольшей длины, какую держит узел: запрос обязан уйти целиком. */
    char user[PX_USER_MAX], pass[PX_PASS_MAX];
    memset(user, 'u', sizeof user - 1); user[sizeof user - 1] = 0;
    memset(pass, 'p', sizeof pass - 1); pass[sizeof pass - 1] = 0;
    struct px_node n;
    http_node(&n, user, pass);
    static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    check("http: длинные имя и пароль — CONNECT прошёл", 0, http_connect_with(&n, ok, sizeof ok - 1, NULL));
    g_tx[g_tx_n < sizeof g_tx ? g_tx_n : sizeof g_tx - 1] = 0;
    check("http: запрос кончается пустой строкой", 1,
          g_tx_n >= 4 && !memcmp(g_tx + g_tx_n - 4, "\r\n\r\n", 4));
    /* base64 от «u…u:p…p»: 127 + 1 + 255 = 383 байта → 512 знаков. */
    const char *b = strstr((const char *)g_tx, "Proxy-Authorization: Basic ");
    size_t bl = b ? strcspn(b + 27, "\r") : 0;
    check("http: Basic целиком (512 знаков)", 512, (long)bl);
}

static void test_http_early_bytes(void) {
    /* Сервер цели говорит первым (SSH, SMTP): его байты приходят тем же чтением, что ответ 200.
     * Они — начало потока цели и обязаны дойти до клиента. */
    struct px_node n;
    http_node(&n, "", "");
    const char *bad[] = {
        "HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.x 200 OK\r\n\r\n", "HTTP/1.1\r\nX: 200 OK\r\n\r\n"
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        check("http: неверная строка статуса", PX_EPROTO, http_connect_with(&n, bad[i], strlen(bad[i]), NULL));
    const char *ok = "HTTP/1.0 204 No Content\r\n\r\n";
    check("http: CONNECT принимает 2xx", 0, http_connect_with(&n, ok, strlen(ok), NULL));
    static const char resp[] = "HTTP/1.1 103 Early Hints\r\nLink: a\r\n\r\nHTTP/1.1 200 OK\r\n\r\nSSH-2.0-x\r\n";
    void *sess = NULL;
    check("http: ответ 200 с данными цели — CONNECT прошёл", 0, http_connect_with(&n, resp, sizeof resp - 1, &sess));
    const struct dialer_ops *ops = &proxy_http_dialer;
    static unsigned char buf[TUNNEL_BUF];
    const unsigned char *data = NULL;
    size_t got = 0;
    g_em_n = 0;
    int rr = ops->read(sess, buf, sizeof buf, &data, &got);
    if (rr == 0 && got) ops->deliver(&n, sess, 0, data, got, emit, NULL);
    check("http: байты цели после заголовков дошли", 1, g_em_n == 11 && !memcmp(g_em, "SSH-2.0-x\r\n", 11));
    free(sess);
}

/* ---- vmess ---------------------------------------------------------------------------------- */

static void test_vmess_key_fail(void) {
    /* Маска длины (SHAKE128) не завелась: отправлять с неинициализированной маской нельзя —
     * сервер получит мусорную длину. Отказ отправки — честный исход. */
    const struct dialer_ops *ops = &proxy_vmess_dialer;
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_VMESS; n.vmess_sec = VMESS_AES128_GCM;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&n, sess, &k, 0);
    ops->connect(&n, sess, 2);
    feed_reset(NULL, 0);
    g_shake_fail = 1;
    int sr = ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
    g_shake_fail = 0;
    check("vmess: SHAKE128 не завёлся — SEND_FATAL", SEND_FATAL, sr);
    check("vmess: на провод ничего не ушло", 0, (long)g_tx_n);
    ops->close(sess);
    free(sess);
    /* Контроль: без отказа запрос уходит. */
    sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    ops->flow_open(&n, sess, &k, 0);
    ops->connect(&n, sess, 2);
    feed_reset(NULL, 0);
    check("vmess: обычный запрос — SEND_OK", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5));
    ops->close(sess);
    free(sess);
}

static void *vm_open_flow(const struct dialer_ops *ops, struct px_node *n, struct flow_key *k, int udp) {
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    ops->flow_open(n, sess, k, udp);
    ops->connect(n, sess, 2);
    feed_reset(NULL, 0);
    g_first_cnt = -1; g_body_seals = 0; g_win = -1; g_win_base = 0;
    return sess;
}

static void *vm_open(const struct dialer_ops *ops, struct px_node *n, struct flow_key *k) {
    return vm_open_flow(ops, n, k, 0);
}

/* Пройти все номера через дайлер. У заглушек маска нулевая, байт V виден в запросе. */
static void test_vmess_limit(enum vmess_sec sec, int udp, int incoming) {
    const struct dialer_ops *ops = &proxy_vmess_dialer;
    struct px_node n = { .proto = PX_VMESS, .vmess_sec = sec };
    struct flow_key k = { .dport = 53 };
    void *s = vm_open_flow(ops, &n, &k, udp);
    const unsigned char datagram[] = {0, 1, 'x'};
    const unsigned char *msg = datagram + (udp ? 0 : 2);
    size_t len = udp ? sizeof datagram : 1;
    unsigned char hdr[38] = {0, 4}, chunk[19] = {0, 17, 'y'};
    printf("vmess %s %s, предел %s\n", sec == VMESS_AUTO ? "auto" :
           sec == VMESS_AES128_GCM ? "aes-128-gcm" : "chacha20-poly1305",
           udp ? "UDP" : "TCP", incoming ? "ответа" : "запроса");
    /* Для ответа расходуем один nonce запроса: у ответа должны остаться все 65536. */
    check("vmess: начало запроса", SEND_OK, ops->send(&n, s, &k, udp, msg, incoming ? len : 0));
    hdr[18] = g_tx[16 + 18 + 8 + 33];
    check("vmess: заголовок ответа", 0, ops->deliver(&n, s, udp, hdr, sizeof hdr, emit, NULL));
    g_opens = 0;
    unsigned i;
    g_tx_n = 0;
    if (incoming) {
        /* В UDP за последней разрешённой записью сразу приходит первый байт следующей. */
        unsigned count = udp ? 65535 : 65536;
        for (i = 0; i < count; i++)
            if (ops->deliver(&n, s, udp, chunk, sizeof chunk, emit, NULL) || g_last_open_cnt != i) break;
        check("vmess: nonce ответа по порядку", count, i);
        unsigned char tail[sizeof chunk + 1] = {0, 17, 'y'};
        check("vmess: запись 65537 — конец ответа", -1,
              ops->deliver(&n, s, udp, tail, udp ? sizeof tail : sizeof chunk, emit, NULL));
        check("vmess: последний nonce ответа", 65535, g_last_open_cnt);
    } else {
        for (i = 0; i < 65536; i++) {
            g_tx_n = 0;
            g_first_cnt = -1;
            if (ops->send(&n, s, &k, udp, msg, len) != SEND_OK || g_first_cnt != (long)i) break;
        }
        check("vmess: все nonce запроса 0…65535 по порядку", 65536, i);
        g_tx_n = 0;
        check("vmess: запись 65537 — конец запроса", SEND_FATAL, ops->send(&n, s, &k, udp, msg, len));
    }
    check("vmess: после отказа сессия закрыта в обе стороны", 1,
          ops->send(&n, s, &k, udp, msg, len) == SEND_FATAL &&
          ops->deliver(&n, s, udp, chunk, 1, emit, NULL) == -1);
    unsigned replies = incoming ? 65536 : 0;
    check("vmess: повторного nonce у AEAD нет, лишних данных нет", 1,
          g_body_seals == (incoming ? 1u : 65536u) && g_opens == replies && !g_tx_n && g_em_calls == replies);
    ops->close(s); free(s);
}

static void test_vmess_limit_batch(int udp) {
    const struct dialer_ops *ops = &proxy_vmess_dialer;
    struct px_node n = { .proto = PX_VMESS, .vmess_sec = VMESS_AUTO };
    struct flow_key k = { .dport = 53 };
    void *s = vm_open_flow(ops, &n, &k, udp);
    static const unsigned char stream[TUNNEL_BUF];
    const unsigned char pair[] = {0, 1, 'a', 0, 1, 'b'};
    for (unsigned i = 0; i < 65535; i++) {
        g_tx_n = 0;
        if (ops->send(&n, s, &k, udp, pair, udp ? 3 : 1) != SEND_OK) break;
    }
    g_tx_n = 0;
    int rc = ops->send(&n, s, &k, udp, udp ? pair : stream, udp ? sizeof pair : sizeof stream);
    check(udp ? "vmess: один nonce на две датаграммы — отказ до шифрования" :
                "vmess: один nonce на два куска TCP — отказ до шифрования",
          1, rc == SEND_FATAL && !g_tx_n && g_body_seals == 65535);
    ops->close(s); free(s);
}

static void test_vmess_faults(void) {
    const struct dialer_ops *ops = &proxy_vmess_dialer;
    struct px_node n = { .proto = PX_VMESS, .vmess_sec = VMESS_AES128_GCM };
    struct flow_key k = { .dport = 53 };
    const unsigned char msg[] = "abc";
    int failures[] = {F_SEAL, F_SHAKE, F_MD5, F_KDF, F_AES, F_OKAY};
    for (size_t i = 0; i < sizeof failures / sizeof *failures; i++) {
        void *s = vm_open(ops, &n, &k);
        g_fault = failures[i];
        g_hash_fail = g_fault == F_OKAY;
        check("vmess: отказ криптографии, в транспорт ничего не попало", 1,
              ops->send(&n, s, &k, 0, msg, 3) == SEND_FATAL && !g_tx_n);
        g_fault = g_hash_fail = 0;
        ops->close(s); free(s);
    }
    for (int i = 0; i < 6; i++) {
        void *s = vm_open(ops, &n, &k);
        ops->send(&n, s, &k, 0, msg, 3);
        unsigned char rx[40] = {0, 4};
        rx[18] = g_tx[16 + 18 + 8 + 33];
        rx[39] = 16;
        if (i == 0) rx[1] = 1;
        if (i == 1) rx[21] = 1;
        if (i == 2) rx[0] = 0xff;
        if (i == 3 || i == 4) g_fault = F_KEY;
        if (i == 5) g_fault = F_SHAKE;
        if (i == 4) {
            g_fault = 0;
            ops->deliver(&n, s, 0, rx, 18, emit, NULL);
            g_fault = F_KEY;
        }
        check("vmess: ошибка ответа до выдачи данных", -1,
              ops->deliver(&n, s, 0, rx + (i == 4 ? 18 : 0), i == 4 ? 20 : i == 2 ? 18 : i == 0 ? 35 : i == 5 ? 40 : 38, emit, NULL));
        g_fault = 0;
        ops->close(s); free(s);
    }
    void *s = vm_open(ops, &n, &k);
    g_win = 107 + 18 + 3;
    check("vmess: окно ровно на IPv4 и один кусок", SEND_OK, ops->send(&n, s, &k, 0, msg, 3));
    g_win = -1;
    ops->close(s); free(s);
}

/* Окно HTTP/2 закрылось (H2_EWINDOW): SEND_AGAIN — «ничего не ушло, повторить те же байты». Счётчик
 * кусков и маска SHAKE двигаться не вправе, иначе повтор уйдёт со следующим nonce и сервер порвёт поток. */
static void test_vmess_window(void) {
    const struct dialer_ops *ops = &proxy_vmess_dialer;
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_VMESS; n.vmess_sec = VMESS_AES128_GCM;
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    static unsigned char big[40000];
    memset(big, 'x', sizeof big);

    /* Заголовок уже ушёл; окно закрыто на первой записи тела. */
    void *sess = vm_open(ops, &n, &k);
    check("vmess: заголовок и первый кусок", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"hello", 5));
    g_win = 0; g_win_base = g_tx_n; g_body_seals = 0; g_first_cnt = -1;
    size_t tx0 = g_tx_n;
    check("vmess: окно закрыто — SEND_AGAIN", SEND_AGAIN, ops->send(&n, sess, &k, 0, (const unsigned char *)"world", 5));
    check("vmess: SEND_AGAIN — на провод ни байта", 0, (long)(g_tx_n - tx0));
    check("vmess: SEND_AGAIN — ничего не запечатано", 0, (long)g_body_seals);
    g_win = -1;
    check("vmess: повтор после открытия окна", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"world", 5));
    check("vmess: повтор — тот же nonce (счётчик 1)", 1, g_first_cnt);
    check("vmess: повтор — один кусок 2+5+16", 2 + 5 + 16, (long)(g_tx_n - tx0));
    ops->close(sess); free(sess);

    /* Тело в несколько кусков (> буфера): окно вмещает часть — отказ целиком, ничего не ушло. */
    sess = vm_open(ops, &n, &k);
    check("vmess: заголовок ушёл", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"a", 1));
    tx0 = g_tx_n; g_body_seals = 0; g_first_cnt = -1;
    g_win = 30000; g_win_base = g_tx_n;
    check("vmess: окно меньше тела — SEND_AGAIN", SEND_AGAIN, ops->send(&n, sess, &k, 0, big, sizeof big));
    check("vmess: большое тело — на провод ни байта", 0, (long)(g_tx_n - tx0));
    check("vmess: большое тело — ничего не запечатано", 0, (long)g_body_seals);
    g_win = -1;
    check("vmess: большое тело повтором", SEND_OK, ops->send(&n, sess, &k, 0, big, sizeof big));
    check("vmess: большое тело — счётчик с 1", 1, g_first_cnt);
    ops->close(sess); free(sess);

    /* Заголовок ещё не ушёл: SEND_AGAIN, повтор с нуля проходит. */
    sess = vm_open(ops, &n, &k);
    g_win = 0; g_win_base = 0;
    check("vmess: окно закрыто до заголовка — SEND_AGAIN", SEND_AGAIN, ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5));
    check("vmess: до заголовка — на провод ни байта", 0, (long)g_tx_n);
    check("vmess: до заголовка — ничего не запечатано", 0, (long)g_body_seals);
    g_win = -1;
    check("vmess: повтор запроса с нуля", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5));
    check("vmess: запрос — заголовок и кусок", 16 + 18 + 8 + 49 + 16 + 2 + 5 + 16, (long)g_tx_n);
    check("vmess: запрос — счётчик с 0", 0, g_first_cnt);
    ops->close(sess); free(sess);
    g_win = -1;
}

/* ---- shadowsocks 2022 ----------------------------------------------------------------------- */

/* Метка времени ответа SIP022 — «сейчас»: сервер с часами в пределах 30 с. */
static void put_ts(unsigned char *o) {
    uint64_t ts = (uint64_t)time(NULL);
    for (int i = 0; i < 8; i++) o[i] = (unsigned char)(ts >> (56 - 8 * i));
}

static void test_ss2022_big_chunk(void) {
    /* SIP022: кусок нагрузки — до 0xFFFF байт (у AEAD до 2022 — 0x3FFF). Ответ сервера с куском в
     * 20480 байт обязан дойти, а не рвать поток. */
    const struct dialer_ops *ops = &proxy_ss_dialer;
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_SS; n.ss_method = SS_2022_AES128; n.ss_key_n = 16;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&n, sess, &k, 0);
    ops->connect(&n, sess, 2);
    feed_reset(NULL, 0);
    check("ss 2022: запрос ушёл", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5));
    unsigned char reqsalt[16];
    memcpy(reqsalt, g_tx, 16);

    enum { BIG = 20480 };
    static unsigned char rx[16 + (11 + 16 + 16) + (100 + 16) + (2 + 16) + (BIG + 16)];
    size_t o = 0;
    memset(rx + o, 7, 16); o += 16;                                  /* соль ответа */
    rx[o++] = 1; put_ts(rx + o); o += 8;                              /* type, timestamp */
    memcpy(rx + o, reqsalt, 16); o += 16;                             /* соль запроса */
    rx[o++] = 0; rx[o++] = 100; memset(rx + o, 0, 16); o += 16;       /* длина первого куска + тег */
    memset(rx + o, 'a', 100); o += 100; memset(rx + o, 0, 16); o += 16;
    rx[o++] = BIG >> 8; rx[o++] = BIG & 0xff; memset(rx + o, 0, 16); o += 16;
    memset(rx + o, 'b', BIG); o += BIG; memset(rx + o, 0, 16); o += 16;
    g_em_n = 0; g_em_calls = 0;
    int dr = 0;
    for (size_t off = 0; off < o && !dr; off += 4096)
        dr = ops->deliver(&n, sess, 0, rx + off, o - off < 4096 ? o - off : 4096, emit, NULL);
    check("ss 2022: кусок 20480 байт — поток цел", 0, dr);
    check("ss 2022: оба куска отданы", 2, (long)g_em_calls);
    ops->close(sess);
    free(sess);
}


/* ---- нисходящий поток: свободное место кольца клиента ---------------------------------------- */

/* Модель стека. Перед каждым проходом (read + deliver) стек убеждается, что в кольце повтора есть
 * CLIENT_ROOM_RESERVE = TUNNEL_BUF + 1024 байт, и больше за проход эмитить нельзя: отказ emit —
 * это обрыв соединения (emit_to_client: «буфер повтора полон»). Дайлер, который за один проход
 * отдаёт больше, рвёт исправный поток. */
#define ROOM_RESERVE (TUNNEL_BUF + 1024)
static unsigned char g_big[1 << 21];
static size_t g_big_n, g_pass_n, g_pass_max;
static int g_overflow;
static int emit_room(void *arg, const unsigned char *p, size_t n) {
    (void)arg;
    if (g_pass_n + n > ROOM_RESERVE) { g_overflow++; return -1; }
    g_pass_n += n;
    if (g_pass_n > g_pass_max) g_pass_max = g_pass_n;
    if (g_big_n + n <= sizeof g_big) { memcpy(g_big + g_big_n, p, n); g_big_n += n; }
    return 0;
}

/* Гоняет ответ сервера так, как гоняет стек: read при непустом, deliver, снова — пока не
 * кончится вход и не опустеет has_data. Возвращает 0 либо код отказа дайлера. */
static int pump_down(const struct dialer_ops *ops, const struct px_node *n, void *sess,
                     const unsigned char *rx, size_t rxn, size_t read_cap) {
    static unsigned char buf[64 * 1024];
    feed_reset(rx, rxn);
    g_rx_chunk = read_cap;
    g_big_n = 0; g_pass_max = 0; g_overflow = 0;
    int rc = 0;
    for (int guard = 0; guard < 100000 && (g_rx_off < g_rx_n || ops->has_data(sess)); guard++) {
        const unsigned char *data = buf; size_t got = 0;
        g_pass_n = 0;
        if (ops->read(sess, buf, read_cap, &data, &got)) { rc = -2; break; }
        if (got && (rc = ops->deliver(n, sess, 0, data, got, emit_room, NULL)) != 0) break;
    }
    g_rx_chunk = 4096;
    return rc;
}

static size_t put_pat(unsigned char *o, size_t len, unsigned char seed) {
    for (size_t i = 0; i < len; i++) o[i] = (unsigned char)(seed + i * 7);
    return len;
}

/* Ответ shadowsocks из nch кусков по plen байт (AEAD заглушена: шифртекст = открытый текст).
 * Эталон нагрузки — в want. 2022: заголовок ответа с солью запроса, как в тесте выше. */
static size_t ss_stream(unsigned char *rx, unsigned char *want, size_t *want_n, int is2022,
                        const unsigned char reqsalt[16], int nch, size_t plen) {
    size_t o = 0; *want_n = 0;
    memset(rx + o, 7, 16); o += 16;
    if (is2022) {
        rx[o++] = 1; put_ts(rx + o); o += 8;
        memcpy(rx + o, reqsalt, 16); o += 16;
        rx[o++] = (unsigned char)(plen >> 8); rx[o++] = (unsigned char)plen;
        memset(rx + o, 0, 16); o += 16;
    }
    for (int i = 0; i < nch; i++) {
        if (!(is2022 && i == 0)) {
            rx[o++] = (unsigned char)(plen >> 8); rx[o++] = (unsigned char)plen;
            memset(rx + o, 0, 16); o += 16;
        }
        put_pat(rx + o, plen, (unsigned char)i);
        put_pat(want + *want_n, plen, (unsigned char)i);
        o += plen; *want_n += plen;
        memset(rx + o, 0, 16); o += 16;
    }
    return o;
}

static void ss_down_case(const char *name, int method, int is2022, int nch, size_t plen, size_t read_cap) {
    const struct dialer_ops *ops = &proxy_ss_dialer;
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_SS; n.ss_method = method; n.ss_key_n = 16;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&n, sess, &k, 0);
    ops->connect(&n, sess, 2);
    feed_reset(NULL, 0);
    ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
    unsigned char reqsalt[16]; memcpy(reqsalt, g_tx, 16);
    unsigned char *rx = malloc(nch * (plen + 40) + 200), *want = malloc((size_t)nch * plen);
    size_t want_n, rxn = ss_stream(rx, want, &want_n, is2022, reqsalt, nch, plen);
    char t[160];
    int rc = pump_down(ops, &n, sess, rx, rxn, read_cap);
    snprintf(t, sizeof t, "%s: поток цел при месте в кольце TUNNEL_BUF+1024 за проход", name);
    check(t, 0, rc);
    snprintf(t, sizeof t, "%s: отказов emit из-за места нет", name);
    check(t, 0, g_overflow);
    snprintf(t, sizeof t, "%s: вся нагрузка отдана", name);
    check(t, (long)want_n, (long)g_big_n);
    snprintf(t, sizeof t, "%s: нагрузка без искажений и в порядке", name);
    check(t, 1, g_big_n == want_n && !memcmp(g_big, want, want_n));
    ops->close(sess); free(sess); free(rx); free(want);
}

static void test_ss_down_room(void) {
    ss_down_case("ss aes-gcm, куски 8158 (Xray)", SS_AES128_GCM, 0, 40, 8158, TUNNEL_BUF);
    ss_down_case("ss aes-gcm, куски 16383", SS_AES128_GCM, 0, 20, 0x3FFF, TUNNEL_BUF);
    ss_down_case("ss 2022, куски 8158", SS_2022_AES128, 1, 40, 8158, TUNNEL_BUF);
    ss_down_case("ss 2022, кусок 40000 больше кольца за проход", SS_2022_AES128, 1, 4, 40000, TUNNEL_BUF);
    ss_down_case("ss 2022, кусок 65535 (предел SIP022)", SS_2022_AES128, 1, 3, 0xFFFF, TUNNEL_BUF);
    /* Размер read в downstream_pump. Несколько полных кадров приходят за один read. */
    ss_down_case("ss aes-gcm, чтение 64 КиБ", SS_AES128_GCM, 0, 40, 8158, 64 * 1024);
    ss_down_case("ss 2022, чтение 64 КиБ", SS_2022_AES128, 1, 40, 8158, 64 * 1024);
}

static void test_vmess_down_room(void) {
    const struct dialer_ops *ops = &proxy_vmess_dialer;
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_VMESS; n.vmess_sec = VMESS_AES128_GCM;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&n, sess, &k, 0);
    ops->connect(&n, sess, 2);
    feed_reset(NULL, 0);
    ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
    unsigned char respv = g_tx[16 + 18 + 8 + 33];      /* H[33] заголовка запроса (заглушки не шифруют) */
    enum { NCH = 40, PL = 8158 };
    static unsigned char rx[(2 + 16) + (4 + 16) + NCH * (2 + PL + 16)], want[NCH * PL];
    size_t o = 0, wn = 0;
    rx[o++] = 0; rx[o++] = 4; memset(rx + o, 0, 16); o += 16;       /* длина заголовка ответа + тег */
    rx[o++] = respv; rx[o++] = 0; rx[o++] = 0; rx[o++] = 0; memset(rx + o, 0, 16); o += 16;
    for (int i = 0; i < NCH; i++) {
        size_t L = PL + 16;
        rx[o++] = (unsigned char)(L >> 8); rx[o++] = (unsigned char)L;
        put_pat(rx + o, PL, (unsigned char)i); put_pat(want + wn, PL, (unsigned char)i);
        o += PL; wn += PL; memset(rx + o, 0, 16); o += 16;
    }
    int rc = pump_down(ops, &n, sess, rx, o, TUNNEL_BUF);
    check("vmess: поток цел при месте в кольце TUNNEL_BUF+1024 за проход", 0, rc);
    check("vmess: отказов emit из-за места нет", 0, g_overflow);
    check("vmess: нагрузка без искажений и в порядке", 1, g_big_n == wn && !memcmp(g_big, want, wn));
    ops->close(sess); free(sess);
}


/* ---- I-416 / I-543: shadowsocks и socks ------------------------------------------------------- */

/* Нагрузка, найденная в записанном потоке ss AEAD (шифр заглушён): соль, затем куски [длина+тег][данные+тег].
 * Для 2022 за солью — фикс-заголовок и var-заголовок (адрес, набивка, данные) как первый кусок.
 * Возвращает сумму нагрузки без адреса, -1 — поток не сходится. */
static long ss_payload_sum(int is2022, size_t keylen) {
    size_t p = keylen;
    long sum = 0;
    int first = 1;
    if (is2022) {
        if (g_tx_n < p + 27) return -1;
        size_t vl = ((size_t)g_tx[p + 9] << 8) | g_tx[p + 10];
        p += 27;
        if (p + vl + 16 > g_tx_n) return -1;
        sum += (long)vl - 7 - 2;
        p += vl + 16;
        first = 0;
    }
    while (p < g_tx_n) {
        if (p + 18 > g_tx_n) return -1;
        size_t l = ((size_t)g_tx[p] << 8) | g_tx[p + 1];
        p += 18;
        if (p + l + 16 > g_tx_n) return -1;
        sum += (long)l - (first ? 7 : 0);
        first = 0;
        p += l + 16;
    }
    return sum;
}

static void *ss_tcp_open(struct px_node *n, int method, size_t keylen, struct flow_key *k) {
    const struct dialer_ops *ops = &proxy_ss_dialer;
    memset(n, 0, sizeof *n);
    n->proto = PX_SS; n->ss_method = method; n->ss_key_n = keylen;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    memset(k, 0, sizeof *k);
    ops->flow_open(n, sess, k, 0);
    ops->connect(n, sess, 2);
    feed_reset(NULL, 0);
    g_win = -1;
    return sess;
}

/* Хвост первого куска не теряется: запись больше места в буфере отправки уходит вся (прежде `break` бросал
 * остаток, а отправка отвечала SEND_OK). */
static void test_ss_first_tail(void) {
    const struct dialer_ops *ops = &proxy_ss_dialer;
    static unsigned char big[40000];
    memset(big, 'x', sizeof big);
    struct px_node n; struct flow_key k;
    void *sess = ss_tcp_open(&n, SS_AES128_GCM, 16, &k);
    int rc = ops->send(&n, sess, &k, 0, big, sizeof big);
    check("ss aead: запись 40000 байт — SEND_OK", SEND_OK, rc);
    check("ss aead: в поток ушла вся нагрузка, хвост первого куска не потерян", (long)sizeof big,
          ss_payload_sum(0, 16));
    ops->close(sess); free(sess);

    sess = ss_tcp_open(&n, SS_2022_AES128, 16, &k);
    rc = ops->send(&n, sess, &k, 0, big, sizeof big);
    check("ss 2022: запись 40000 байт — SEND_OK", SEND_OK, rc);
    check("ss 2022: в поток ушла вся нагрузка", (long)sizeof big, ss_payload_sum(1, 16));
    ops->close(sess); free(sess);
}

/* Отказ окна без единой записи не двигает счётчик nonce: повтор тех же байтов запечатывается теми же
 * номерами, иначе сервер не открыл бы ни одного куска. */
static void test_ss_again_nonce(void) {
    {
        const struct dialer_ops *ops = &proxy_ss_dialer;
        struct px_node n; struct flow_key k;
        void *ss = ss_tcp_open(&n, SS_NONE, 0, &k);
        for (int i = 0; i < 2; i++) {
            g_win = 0; g_win_base = g_tx_n;
            check("ss none: повтор при закрытом окне", SEND_AGAIN,
                  ops->send(&n, ss, &k, 0, (const unsigned char *)"abc", 3));
            g_win = -1;
            check("ss none: после открытия окна", SEND_OK,
                  ops->send(&n, ss, &k, 0, (const unsigned char *)"abc", 3));
        }
        check("ss none: адрес ушёл один раз", 1, g_tx_n == 13 && g_tx[0] == 1 && !memcmp(g_tx + 7, "abcabc", 6));
        ops->close(ss); free(ss);
    }
    const struct dialer_ops *ops = &proxy_ss_dialer;
    struct px_node n; struct flow_key k;
    void *sess = ss_tcp_open(&n, SS_AES128_GCM, 16, &k);
    check("ss: первая запись ушла", SEND_OK, ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5));
    g_win = 10; g_win_base = g_tx_n;                     /* окно закрыто: запись в 100 байт не влезет */
    unsigned char d[100]; memset(d, 'd', sizeof d);
    g_first_cnt = -1;
    check("ss: окно закрыто — SEND_AGAIN", SEND_AGAIN, ops->send(&n, sess, &k, 0, d, sizeof d));
    long first = g_first_cnt;
    g_win = -1;
    g_first_cnt = -1;
    check("ss: повтор ушёл", SEND_OK, ops->send(&n, sess, &k, 0, d, sizeof d));
    check("ss: повтор запечатан теми же номерами nonce, что и отказанная попытка", first, g_first_cnt);
    ops->close(sess); free(sess);
}

/* Пачка UDP: AGAIN на первой датаграмме — «ничего не ушло», на следующих — остаток теряется без повтора
 * (повтор послал бы ушедшие дважды). */
static void test_udp_partial(const char *who, const struct dialer_ops *ops, struct px_node *n) {
    char t[160];
    static unsigned char batch[3 * (2 + 4)];
    for (int i = 0; i < 3; i++) { batch[i * 6] = 0; batch[i * 6 + 1] = 4; memset(batch + i * 6 + 2, 'u' + i, 4); }
    /* Порт назначения не 0: ключ с нулевым портом — сессия по источнику (DC_UDP_CONE), где адрес
     * едет в каждой датаграмме, а здесь датаграммы голые. */
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    g_udp_fd = FAKE_UDP_FD;
    int sp[2] = { -1, -1 };
    if (n->proto == PX_SOCKS) {          /* управляющее TCP: выбор метода и ответ ASSOCIATE (0.0.0.0:0) */
        unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 1 };
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 || write(sp[1], rep, sizeof rep) != (ssize_t)sizeof rep) return;
        g_tcp_fd = sp[0];
    }
    ops->flow_open(n, sess, &k, 1);
    ops->connect(n, sess, 2);

    g_udp_calls = 0; g_udp_sent = 0; g_udp_eagain = 1;
    snprintf(t, sizeof t, "%s udp: AGAIN на первой датаграмме — SEND_AGAIN, ничего не ушло", who);
    check(t, SEND_AGAIN, ops->send(n, sess, &k, 1, batch, sizeof batch));
    check("  ушло датаграмм", 0, g_udp_sent);

    g_udp_calls = 0; g_udp_sent = 0; g_udp_eagain = 2;
    snprintf(t, sizeof t, "%s udp: AGAIN на второй — SEND_OK (остаток потерян, повтора нет)", who);
    check(t, SEND_OK, ops->send(n, sess, &k, 1, batch, sizeof batch));
    check("  ушла одна датаграмма", 1, g_udp_sent);

    g_udp_eagain = 0; g_udp_calls = 0; g_udp_sent = 0;
    check("  без отказов уходят все три", SEND_OK, ops->send(n, sess, &k, 1, batch, sizeof batch));
    check("  ушло датаграмм", 3, g_udp_sent);
    ops->close(sess); free(sess);
    if (sp[1] >= 0) close(sp[1]);
    g_tcp_fd = -1;
    g_udp_fd = -1;
}

/* socks5: ответ авторизации — версия 1 (RFC 1929), а не 5; пароль принят только при 01 00. */
static int g_sock_wrote;
static int socks_try_rep(const unsigned char *rep, size_t rep_n, int with_user, int ver) {
    const struct dialer_ops *ops = &proxy_socks_dialer;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return -999;
    if (write(sp[1], rep, rep_n) != (ssize_t)rep_n) return -999;
    g_tcp_fd = sp[0];
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_SOCKS; n.socks_ver = ver;
    if (with_user) { snprintf(n.user, sizeof n.user, "u"); snprintf(n.pass, sizeof n.pass, "p"); }
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&n, sess, &k, 0);
    int rc = ops->connect(&n, sess, 2);
    ops->close(sess); free(sess);
    /* Что клиент успел написать серверу сверх приветствия: у узла без имени — ни байта авторизации. */
    unsigned char got[64];
    ssize_t gn = read(sp[1], got, sizeof got);
    g_sock_wrote = gn > 0 ? (int)gn : 0;
    close(sp[1]);
    g_tcp_fd = -1;
    return rc;
}

/* Выбор метода, авторизация, ответ CONNECT. */
static int socks_auth_try_n(unsigned char method, unsigned char ver, unsigned char status, int with_user) {
    unsigned char rep[] = { 5, method, ver, status, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    return socks_try_rep(rep, sizeof rep, with_user, 5);
}

static int socks_auth_try(unsigned char ver, unsigned char status) {
    return socks_auth_try_n(2, ver, status, 1);
}

/* SOCKS5 UDP: ответ из трёх байт (RSV RSV FRAG без типа адреса) — не датаграмма, и тип адреса за ним
 * не читается. Прежде проверка «got < 3» пропускала got == 3, и читался rx[3] — байт за концом. Три байта
 * кладутся в конец страницы, за ней — страница без доступа: чтение за конец роняет ребёнка. */
static void test_socks_udp_short(void) {
    long pg = sysconf(_SC_PAGESIZE);
    unsigned char *m = mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) { check("socks5 udp: mmap", 0, -1); return; }
    mprotect(m + pg, (size_t)pg, PROT_NONE);
    static const unsigned char cases[][4] = { { 0, 0, 0 }, { 0, 0, 0, 1 } };
    static const size_t lens[] = { 3, 4 };
    for (size_t c = 0; c < 2; c++) {
        unsigned char *rx = m + pg - lens[c];
        memcpy(rx, cases[c], lens[c]);
        fflush(stdout);
        pid_t pid = fork();
        if (pid == 0) {
            struct px_node n; memset(&n, 0, sizeof n);
            n.proto = PX_SOCKS; n.socks_ver = 5;
            g_em_calls = 0;
            int r = proxy_socks_dialer.deliver(&n, NULL, 1, rx, lens[c], emit, NULL);
            _exit(r == 0 && g_em_calls == 0 ? 0 : 3);
        }
        int st = 0;
        waitpid(pid, &st, 0);
        char t[100];
        snprintf(t, sizeof t, "socks5 udp: ответ из %zu байт — отброшен, за конец не читается", lens[c]);
        check(t, 1, WIFEXITED(st) && WEXITSTATUS(st) == 0);
    }
    munmap(m, (size_t)pg * 2);
}

static void test_udp_read(int socks, int port) {
    const struct dialer_ops *ops = socks ? &proxy_socks_dialer : &proxy_ss_dialer;
    struct px_node n = { .proto = socks ? PX_SOCKS : PX_SS, .socks_ver = 5, .ss_method = SS_NONE };
    struct flow_key k = { .dport = 53 };
    int dg[2], sp[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, dg) || socketpair(AF_UNIX, SOCK_STREAM, 0, sp)) abort();
    unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, (unsigned char)port };
    if (write(sp[1], rep, sizeof rep) != sizeof rep) abort();
    g_tcp_fd = sp[0]; g_udp_fd = dg[0];
    void *s = calloc(1, ops->sess_size);
    ops->clear(s);
    ops->flow_open(&n, s, &k, 1);
    int rc = ops->connect(&n, s, 2);
    check("UDP: нужен порт ретранслятора", port ? 0 : PX_EPROTO, rc);
    if (!rc) {
        unsigned char buf[64];
        static unsigned char big[UDP_DGRAM_ABS + 2];
        const unsigned char *data;
        size_t got;
        if (send(dg[1], "", 0, 0) || send(dg[1], big, sizeof big, 0) != sizeof big ||
            send(dg[1], "x", 1, 0) != 1) abort();
        check("UDP: пустой пакет не закрывает связь", 0, ops->read(s, buf, sizeof buf, &data, &got));
        check("UDP: усечённый пакет отброшен", 1, !ops->read(s, buf, sizeof buf, &data, &got) && !got);
        check("UDP: следующий пакет цел", 1, !ops->read(s, buf, sizeof buf, &data, &got) && got == 1 && *data == 'x');
    } else close(dg[0]);
    ops->close(s); free(s);
    close(dg[1]); close(sp[1]);
    if (!socks) close(sp[0]);
    g_tcp_fd = g_udp_fd = -1;
}

static void test_socks(void) {
    unsigned char v4[8] = {4, 0x5a};
    check("socks4: первый байт ответа не ноль", PX_EPROTO, socks_try_rep(v4, sizeof v4, 0, 4));
    unsigned char empty[] = {5, 0, 5, 0, 0, 3, 0, 0, 1};
    check("socks5: пустое имя в ответе", PX_EPROTO, socks_try_rep(empty, sizeof empty, 0, 5));
    test_udp_read(1, 0);
    test_udp_read(1, 1);
    test_udp_read(0, 1);
    unsigned char rsv[] = {5, 0, 5, 0, 1, 1, 0, 0, 0, 0, 0, 1};
    check("socks5: неверный RSV ответа", PX_EPROTO, socks_try_rep(rsv, sizeof rsv, 0, 5));
    unsigned char bad[][11] = {{1, 0, 0, 1}, {0, 0, 0, 3, 0}};
    for (size_t i = 0; i < 2; i++) {
        g_em_calls = 0;
        proxy_socks_dialer.deliver(NULL, NULL, 1, bad[i], 11, emit, NULL);
        check("socks5: неверный RSV или пустое имя в UDP", 0, (long)g_em_calls);
    }
    test_socks_udp_short();
    check("socks5: авторизация 01 00 принята", 0, socks_auth_try(1, 0));
    check("socks5: ответ авторизации с чужой версией (00 00) — PX_EPROTO", PX_EPROTO, socks_auth_try(0, 0));
    check("socks5: ответ 01 01 — отказ пароля", PX_EAUTH, socks_auth_try(1, 1));
    /* Узел без имени предложил только 00, сервер выбрал 02 — отказ, пустые имя и пароль не уходят
     * (по PR #21). Ответ 00 на узле с именем — по-прежнему допустим. */
    check("socks5: без имени, сервер выбрал 02 — PX_EAUTH", PX_EAUTH, socks_auth_try_n(2, 1, 0, 0));
    check("  на провод ушло только приветствие 05 01 00", 3, g_sock_wrote);
    check("socks5: ответ FF (ничего не подошло) — PX_EAUTH", PX_EAUTH, socks_auth_try_n(0xFF, 1, 0, 1));
    {
        unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };    /* метод 00 и сразу ответ CONNECT */
        check("socks5: имя задано, сервер выбрал 00 — принято", 0, socks_try_rep(rep, sizeof rep, 1, 5));
    }
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_SOCKS; n.socks_ver = 5;
    test_udp_partial("socks", &proxy_socks_dialer, &n);
    memset(&n, 0, sizeof n);
    n.proto = PX_SS; n.ss_method = SS_AES128_GCM; n.ss_key_n = 16;
    test_udp_partial("ss", &proxy_ss_dialer, &n);
}

/* SIP022: метка времени ответа сервера — в пределах 30 с от нашей. Метки за 2^63 (знаковое переполнение
 * в прежнем «(int64_t)ts - now»: под UBSan — падение), ноль и максимум — отказ, без UB. */
static void test_ss2022_ts(void) {
    const struct dialer_ops *ops = &proxy_ss_dialer;
    enum { NREL = 5 };
    long skews[] = { 0, 25, -25, 40, -40, 0, 0, 0, 0 };
    uint64_t absts[] = { 0, 0, 0, 0, 0, 0x8000000000000000ull, 0x8000000000000001ull, UINT64_MAX, 1 };
    int want[] = { 0, 0, 0, -1, -1, -1, -1, -1, -1 };
    for (size_t i = 0; i < sizeof skews / sizeof *skews; i++) {
        struct px_node n; struct flow_key k;
        void *sess = ss_tcp_open(&n, SS_2022_AES128, 16, &k);
        ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
        unsigned char reqsalt[16]; memcpy(reqsalt, g_tx, 16);
        unsigned char rx[16 + 27 + 16 + 100 + 16];
        size_t o = 0;
        memset(rx + o, 7, 16); o += 16;
        uint64_t ts = i < NREL ? (uint64_t)((long)time(NULL) + skews[i]) : absts[i];
        rx[o++] = 1;
        for (int b = 0; b < 8; b++) rx[o++] = (unsigned char)(ts >> (56 - 8 * b));
        memcpy(rx + o, reqsalt, 16); o += 16;
        rx[o++] = 0; rx[o++] = 100; memset(rx + o, 0, 16); o += 16;
        memset(rx + o, 'a', 100); o += 100; memset(rx + o, 0, 16); o += 16;
        g_em_n = 0; g_em_calls = 0;
        int dr = ops->deliver(&n, sess, 0, rx, o, emit, NULL);
        char t[120];
        if (i < NREL)
            snprintf(t, sizeof t, "ss 2022: метка времени ответа %+lds от нашей — %s", skews[i], want[i] ? "отказ" : "принята");
        else
            snprintf(t, sizeof t, "ss 2022: метка времени ответа %#llx — отказ", (unsigned long long)ts);
        check(t, want[i], dr);
        ops->close(sess); free(sess);
    }
}

/* I-528: крупные датаграммы у прокси-дайлеров. Прежде каждый резал по UDP_DGRAM_MAX (4096), и датаграмма
 * больше терялась; теперь предел — у протокола (dgram_max), буферы берутся по размеру. */
static void test_big_dgram(void) {
    static unsigned char big[2 + 40000];
    big[0] = 40000 >> 8; big[1] = 40000 & 255;
    for (size_t i = 0; i < 40000; i++) big[2 + i] = (unsigned char)(i * 7 + 3);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    static unsigned char fr[UDP_DGRAM_ABS + 64];
    check("dgram_max: trojan — UDP_DGRAM_ABS", 1, proxy_trojan_dialer.dgram_max == UDP_DGRAM_ABS);
    check("dgram_max: vmess — один кусок тела (0x3FEF)", 1, proxy_vmess_dialer.dgram_max == 0x3FEF);
    check("dgram_max: ss и socks — больше 4096, пакет с обрамлением влезает в UDP_DGRAM_ABS", 1,
          proxy_ss_dialer.dgram_max > UDP_DGRAM_MAX && proxy_ss_dialer.dgram_max < UDP_DGRAM_ABS &&
          proxy_socks_dialer.dgram_max > UDP_DGRAM_MAX && proxy_socks_dialer.dgram_max < UDP_DGRAM_ABS);
    check("dgram_frame: trojan берёт 40000 байт, vmess — нет (кусок), socks и ss — берут", 1,
          proxy_trojan_dialer.dgram_frame(big + 2, 40000, fr, sizeof fr) == 40002 &&
          proxy_vmess_dialer.dgram_frame(big + 2, 40000, fr, sizeof fr) == 0 &&
          proxy_socks_dialer.dgram_frame(big + 2, 40000, fr, sizeof fr) == 40002 &&
          proxy_ss_dialer.dgram_frame(big + 2, 40000, fr, sizeof fr) == 40002);
    check("dgram_frame: за пределом протокола — отказ",  1,
          proxy_trojan_dialer.dgram_frame(big + 2, UDP_DGRAM_ABS + 1, fr, sizeof fr) == 0 &&
          proxy_socks_dialer.dgram_frame(big + 2, proxy_socks_dialer.dgram_max + 1, fr, sizeof fr) == 0);

    /* socks5 и shadowsocks: 40000 байт — ОДИН пакет узлу (раньше буфер на стеке в 4 КБ). */
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_SOCKS; n.socks_ver = 5;
    for (int who = 0; who < 2; who++) {
        const struct dialer_ops *ops = who ? &proxy_ss_dialer : &proxy_socks_dialer;
        if (who) { memset(&n, 0, sizeof n); n.proto = PX_SS; n.ss_method = SS_AES128_GCM; n.ss_key_n = 16; }
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        g_udp_fd = FAKE_UDP_FD;
        int sp[2] = { -1, -1 };
        if (!who) {
            unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 1 };
            if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 || write(sp[1], rep, sizeof rep) != (ssize_t)sizeof rep) return;
            g_tcp_fd = sp[0];
        }
        ops->flow_open(&n, sess, &k, 1);
        ops->connect(&n, sess, 2);
        g_udp_calls = 0; g_udp_sent = 0; g_udp_eagain = 0; g_udp_last = 0;
        int rc = ops->send(&n, sess, &k, 1, big, sizeof big);
        check(who ? "ss udp: датаграмма 40000 байт ушла одним пакетом" : "socks udp: датаграмма 40000 байт ушла одним пакетом",
              1, rc == SEND_OK && g_udp_sent == 1 && g_udp_last >= 40000 && g_udp_last < 40000 + 64);
        ops->close(sess); free(sess);
        if (sp[1] >= 0) close(sp[1]);
        g_tcp_fd = -1;
        g_udp_fd = -1;
    }

    /* trojan: вверх — один пакет с адресом, длиной и CRLF; вниз — по частям в 1000 байт, отдаётся целиком. */
    {
        const struct dialer_ops *ops = &proxy_trojan_dialer;
        struct px_node tn; memset(&tn, 0, sizeof tn);
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        ops->flow_open(&tn, sess, &k, 1);
        g_win = -1;
        feed_reset(NULL, 0);
        int rc = ops->send(&tn, sess, &k, 1, big, sizeof big);
        check("trojan udp: датаграмма 40000 байт ушла целиком (заголовок, адрес, длина, CRLF, данные)", 1,
              rc == SEND_OK && g_tx_n == 56 + 2 + 1 + 7 + 2 + 7 + 2 + 2 + 2 + 40000 - 2 - 2 + 2 &&
              !memcmp(g_tx + g_tx_n - 40000, big + 2, 40000));
        free(sess);

        static unsigned char down[7 + 2 + 2 + 40000];
        size_t o = 0;
        down[o++] = 1; memset(down + o, 5, 4); o += 4; down[o++] = 0; down[o++] = 53;
        down[o++] = 40000 >> 8; down[o++] = 40000 & 255; down[o++] = '\r'; down[o++] = '\n';
        memcpy(down + o, big + 2, 40000); o += 40000;
        trojan_deliver_bytes(down, o, 1000);
        check("trojan udp: датаграмма 40000 байт от узла по частям — одна, целиком", 1,
              g_em_calls == 1 && g_em_n == 40000 && !memcmp(g_em, big + 2, 40000));
        /* Больше предела протокола — выброшена по точной длине, следующая жива. */
        static unsigned char two[7 + 2 + 2 + 65535 + 7 + 2 + 2 + 2];
        o = 0;
        two[o++] = 1; memset(two + o, 5, 4); o += 4; two[o++] = 0; two[o++] = 53;
        two[o++] = 0xff; two[o++] = 0xff; two[o++] = '\r'; two[o++] = '\n';
        memset(two + o, 'z', 65535); o += 65535;
        two[o++] = 1; memset(two + o, 5, 4); o += 4; two[o++] = 0; two[o++] = 53;
        two[o++] = 0; two[o++] = 2; two[o++] = '\r'; two[o++] = '\n';
        two[o++] = 'o'; two[o++] = 'k';
        trojan_deliver_bytes(two, o, 4096);
        check("trojan udp: датаграмма 65535 (больше UDP_DGRAM_ABS) выброшена, следующая жива", 1,
              g_em_calls == 1 && g_em_n == 2 && !memcmp(g_em, "ok", 2));
    }
}

/* I-534: живая запись socks5 TCP. Без неё send ждал сокет узла до срока; теперь, когда узел не читает, данные уходят в
 * очередь сессии, вызов возвращается сразу, room сужается (обратное давление), а flush дошлёт остаток по порядку. */
static void test_socks_live(void) {
    const struct dialer_ops *ops = &proxy_socks_dialer;
    int sp[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) return;
    unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };   /* метод без авторизации, ответ CONNECT */
    if (write(sp[1], rep, sizeof rep) != (ssize_t)sizeof rep) return;
    g_tcp_fd = sp[0];
    struct px_node n; memset(&n, 0, sizeof n);
    n.proto = PX_SOCKS; n.socks_ver = 5;
    void *sess = calloc(1, ops->sess_size);
    ops->clear(sess);
    struct flow_key k; memset(&k, 0, sizeof k); k.dport = 53;
    ops->flow_open(&n, sess, &k, 0);
    int rc = ops->connect(&n, sess, 2);
    g_tcp_fd = -1;
    unsigned char first[64];
    (void)!read(sp[1], first, sizeof first);                     /* приветствие и CONNECT, уже ушедшие */
    check("socks live: стенд — связь с узлом открыта", 0, rc);
    int small = 4096;
    setsockopt(ops->fd(sess), SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    setsockopt(sp[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
    static unsigned char blob[1 << 20];
    for (size_t i = 0; i < sizeof blob; i++) blob[i] = (unsigned char)(i * 29 + 5);
    ops->live(sess);
    check("socks live: до записи очередь пуста, места без предела", 1, ops->out_pending(&n, sess) == 0 && ops->room(&n, sess) == -1);
    check("socks live: мегабайт принят сразу (SEND_OK), узел не читает", SEND_OK, ops->send(&n, sess, &k, 0, blob, sizeof blob));
    check("socks live: остаток в очереди сессии", 1, ops->out_pending(&n, sess) > (1 << 20) - 100000);
    check("socks live: места нет (очередь больше порога) — обратное давление", 0, ops->room(&n, sess));
    /* Узел читает — слив: байты в том же порядке. */
    static unsigned char rx[1 << 20];
    size_t off = 0;
    for (int round = 0; round < 200000 && off < sizeof rx; round++) {
        ssize_t r = recv(sp[1], rx + off, sizeof rx - off, MSG_DONTWAIT);
        if (r > 0) off += (size_t)r;
        if (ops->out_pending(&n, sess)) ops->out_flush(&n, sess);
    }
    check("socks live: слив — все байты, в том же порядке", 1, off == sizeof rx && !memcmp(rx, blob, sizeof rx));
    check("socks live: очередь пуста, место снова без предела", 1, ops->out_pending(&n, sess) == 0 && ops->room(&n, sess) == -1);
    ops->close(sess);
    free(sess);
    close(sp[1]);
}

/* ---- адрес назначения IPv6 (D-S3.1, I-566) --------------------------------------------------- */

static const unsigned char V6D[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };

static void v6_key(struct flow_key *k) {
    memset(k, 0, sizeof *k);
    k->v6 = 1;
    memcpy(k->dst6, V6D, 16);
    inet_pton(AF_INET6, "2001:db8::2", k->src6);
    k->dport = 443;
    k->sport = 5000;
}

static void test_v6_dial(void) {
    struct flow_key k;
    v6_key(&k);

    /* http: CONNECT и Host с адресом в скобках. */
    {
        const struct dialer_ops *ops = &proxy_http_dialer;
        struct px_node n;
        http_node(&n, "", "");
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        ops->flow_open(&n, sess, &k, 0);
        static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
        feed_reset((const unsigned char *)ok, sizeof ok - 1);
        int rc = ops->connect(&n, sess, 2);
        g_tx[g_tx_n < sizeof g_tx ? g_tx_n : sizeof g_tx - 1] = 0;
        check("http IPv6: CONNECT прошёл", 0, rc);
        check("http IPv6: CONNECT [адрес]:порт и Host в скобках", 1,
              strstr((const char *)g_tx, "CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n") == (const char *)g_tx);
        free(sess);
    }

    /* socks5: CONNECT с ATYP 4. */
    {
        const struct dialer_ops *ops = &proxy_socks_dialer;
        int sp[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) { check("socks5 IPv6: пара сокетов", 0, 1); return; }
        unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };   /* метод без авторизации, ответ CONNECT */
        if (write(sp[1], rep, sizeof rep) != (ssize_t)sizeof rep) return;
        g_tcp_fd = sp[0];
        struct px_node n; memset(&n, 0, sizeof n);
        n.proto = PX_SOCKS; n.socks_ver = 5;
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        ops->flow_open(&n, sess, &k, 0);
        int rc = ops->connect(&n, sess, 2);
        unsigned char got[64];
        ssize_t gn = read(sp[1], got, sizeof got);
        static const unsigned char want[] = { 5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0xbb };
        int has = 0;
        for (ssize_t i = 0; gn > 0 && i + (ssize_t)sizeof want <= gn; i++)
            if (!memcmp(got + i, want, sizeof want)) has = 1;
        check("socks5 IPv6: CONNECT принят", 0, rc);
        check("socks5 IPv6: запрос 05 01 00 04 + 16 байт адреса + порт", 1, has);
        ops->close(sess); free(sess);
        close(sp[1]);
        g_tcp_fd = -1;
    }

    /* socks4: адресов IPv6 нет — отказ, а не усечённый адрес. */
    {
        const struct dialer_ops *ops = &proxy_socks_dialer;
        int sp[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0) {
            unsigned char rep[] = { 0, 0x5a, 0, 0, 0, 0, 0, 0 };
            if (write(sp[1], rep, sizeof rep) != (ssize_t)sizeof rep) return;
            g_tcp_fd = sp[0];
            struct px_node n; memset(&n, 0, sizeof n);
            n.proto = PX_SOCKS; n.socks_ver = 4;
            void *sess = calloc(1, ops->sess_size);
            ops->clear(sess);
            ops->flow_open(&n, sess, &k, 0);
            int rc = ops->connect(&n, sess, 2);
            unsigned char got[64];
            ssize_t gn = read(sp[1], got, sizeof got);
            check("socks4 IPv6: отказ PX_EADDR, на провод запроса не ушло", 1, rc == PX_EADDR && gn <= 0);
            ops->close(sess); free(sess);
            close(sp[1]);
            g_tcp_fd = -1;
        }
    }

    /* trojan: после пароля CRLF, команда, ATYP 4, адрес, порт, CRLF. */
    {
        const struct dialer_ops *ops = &proxy_trojan_dialer;
        struct px_node n; memset(&n, 0, sizeof n);
        n.proto = PX_TROJAN;
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        ops->flow_open(&n, sess, &k, 0);
        ops->connect(&n, sess, 2);
        feed_reset(NULL, 0);
        int sr = ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
        check("trojan IPv6: запрос ушёл", SEND_OK, sr);
        check("trojan IPv6: заголовок — команда 1, ATYP 4, адрес, порт, CRLF, затем данные", 1,
              g_tx_n == 56 + 2 + 1 + 19 + 2 + 5 && g_tx[58] == 1 && g_tx[59] == 4 &&
              !memcmp(g_tx + 60, V6D, 16) && g_tx[76] == 0x01 && g_tx[77] == 0xbb &&
              g_tx[78] == '\r' && g_tx[79] == '\n' && !memcmp(g_tx + 80, "GET /", 5));
        ops->close(sess); free(sess);
    }

    /* shadowsocks без шифра: адрес и данные идут открыто — ATYP 4. */
    {
        const struct dialer_ops *ops = &proxy_ss_dialer;
        struct px_node n; memset(&n, 0, sizeof n);
        n.proto = PX_SS; n.ss_method = SS_NONE; n.ss_key_n = 16;
        void *sess = calloc(1, ops->sess_size);
        ops->clear(sess);
        ops->flow_open(&n, sess, &k, 0);
        ops->connect(&n, sess, 2);
        feed_reset(NULL, 0);
        g_win = -1;
        int sr = ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
        check("shadowsocks IPv6: первый кусок — ATYP 4, адрес, порт, данные", 1,
              sr == SEND_OK && g_tx_n == 19 + 5 && g_tx[0] == 4 && !memcmp(g_tx + 1, V6D, 16) &&
              g_tx[17] == 0x01 && g_tx[18] == 0xbb && !memcmp(g_tx + 19, "GET /", 5));
        ops->close(sess); free(sess);
    }

    /* vmess: заголовок с адресом IPv6 длиннее на двенадцать байт. */
    {
        const struct dialer_ops *ops = &proxy_vmess_dialer;
        struct px_node n; memset(&n, 0, sizeof n);
        n.proto = PX_VMESS; n.vmess_sec = VMESS_AES128_GCM;
        void *sess = vm_open(ops, &n, &k);
        int sr = ops->send(&n, sess, &k, 0, (const unsigned char *)"GET /", 5);
        check("vmess IPv6: запрос — заголовок на 12 байт длиннее (61 вместо 49) и кусок", 1,
              sr == SEND_OK && g_tx_n == 16 + 18 + 8 + 61 + 16 + 2 + 5 + 16);
        ops->close(sess); free(sess);
    }
}

/* Крайние размеры датаграммы с адресом IPv6: обрамление длиннее, чем у IPv4, и запас на нём не должен кончаться. */
static void test_v6_edge(void) {
    struct flow_key k;
    v6_key(&k);
    /* trojan: первая датаграмма потока (заголовок 80 байт) чуть меньше порога кучи — раньше SEND_FATAL. */
    {
        const struct dialer_ops *ops = &proxy_trojan_dialer;
        struct px_node tn; memset(&tn, 0, sizeof tn);
        void *sess = calloc(1, ops->sess_size);
        static unsigned char d[2 + 18346];
        d[0] = 18346 >> 8; d[1] = 18346 & 255;
        ops->clear(sess);
        ops->flow_open(&tn, sess, &k, 1);
        g_win = -1;
        feed_reset(NULL, 0);
        int rc = ops->send(&tn, sess, &k, 1, d, sizeof d);
        check("trojan udp IPv6: первая датаграмма 18346 байт (у порога буфера) ушла", SEND_OK, rc);
        free(sess);
    }
    /* socks5: пакет с адресом IPv6 (22 байта обрамления) при самой крупной датаграмме — не больше UDP_DGRAM_ABS. */
    {
        const struct dialer_ops *ops = &proxy_socks_dialer;
        size_t dl = ops->dgram_max;
        static unsigned char d[2 + UDP_DGRAM_ABS];
        d[0] = (unsigned char)(dl >> 8); d[1] = (unsigned char)dl;
        struct px_node n; memset(&n, 0, sizeof n);
        n.proto = PX_SOCKS; n.socks_ver = 5;
        void *sess = calloc(1, ops->sess_size);
        int sp[2];
        unsigned char rep[] = { 5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 1 };
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0 || write(sp[1], rep, sizeof rep) != (ssize_t)sizeof rep) return;
        g_tcp_fd = sp[0];
        g_udp_fd = FAKE_UDP_FD;
        ops->clear(sess);
        ops->flow_open(&n, sess, &k, 1);
        ops->connect(&n, sess, 2);
        g_udp_calls = 0; g_udp_sent = 0; g_udp_eagain = 0; g_udp_last = 0;
        int rc = ops->send(&n, sess, &k, 1, d, 2 + dl);
        check("socks udp IPv6: самая крупная датаграмма — пакет не больше UDP_DGRAM_ABS", 1,
              rc == SEND_OK && g_udp_last <= UDP_DGRAM_ABS);
        ops->close(sess); free(sess);
        close(sp[1]);
        g_tcp_fd = -1; g_udp_fd = -1;
    }
}

static void test_probe(void) {
    struct px_node node = { .proto = PX_SS, .ss_method = SS_NONE };
    char why[128];
    probe_window = 1;
    g_win = 0;
    g_tx_n = g_win_base = g_rx_off = 0;
    g_rx = (const unsigned char *)"HTTP";
    g_rx_n = 4;
    int hs = -1, ttfb = -1;
    check("проба: после открытия окна запрос повторён", 0,
          px_probe(&node, 1, why, sizeof why, &hs, &ttfb));
    check("проба: измерены рукопожатие и ответ после SEND_AGAIN", 1, hs >= 0 && ttfb >= 0);
    check("проба: запрос ушёл один раз с адресом", 1,
          g_tx_n == 7 + strlen("GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n") &&
          !memcmp(g_tx + 7, "GET /", 5));
    probe_window = 0;
    g_rx_n = g_rx_off = g_tx_n = 0;
    check("проба: EOF без ответа", 1, px_probe(&node, 1, why, sizeof why, NULL, &ttfb) != 0);
    check("проба: нет данных — нет TTFB", -1, ttfb);
    g_opens_n = 0; g_answer_at = 2; g_rx_n = g_rx_off = g_tx_n = 0;
    check("проба: первая цель молчит, вторая ответила — узел жив", 0,
          px_probe(&node, 1, why, sizeof why, &hs, &ttfb));
    static const unsigned char second[] = { 1, 216, 239, 32, 21, 0, 80 };
    check("проба: вторая связь — к 216.239.32.21:80 за generate_204", 1,
          g_opens_n == 2 && ttfb >= 0 && !memcmp(g_tx, second, sizeof second) &&
          !memcmp(g_tx + 7, "GET /generate_204 ", 18));
    g_opens_n = 0; g_answer_at = 1; g_rx_n = g_rx_off = g_tx_n = 0;
    check("проба: первая цель ответила — второй связи нет", 1,
          px_probe(&node, 1, why, sizeof why, NULL, NULL) == 0 && g_opens_n == 1);
    g_opens_n = 0; g_answer_at = 0; g_rx_n = g_rx_off = g_tx_n = 0;
    check("проба: молчат обе цели — отказ после двух связей", 1,
          px_probe(&node, 1, why, sizeof why, NULL, NULL) != 0 && g_opens_n == 2);
    g_opens_n = 0; g_open_fail = 1;
    check("проба: узел недоступен — вторую цель не пробуем", 1,
          px_probe(&node, 1, why, sizeof why, NULL, NULL) != 0 && g_opens_n == 1);
    g_open_fail = 0;
    /* http называет цель при подключении: отказ в ней — тоже не отказ узла. */
    struct px_node web = { .proto = PX_HTTP };
    static const char denied[] = "HTTP/1.1 403 Forbidden\r\n\r\n";
    g_opens_n = 0; g_answer_at = 2; g_answer = "HTTP/1.1 200 OK\r\n\r\nHTTP";
    g_rx = (const unsigned char *)denied; g_rx_n = strlen(denied); g_rx_off = g_tx_n = 0;
    check("проба http: в первой цели отказано, вторая ответила — узел жив", 0,
          px_probe(&web, 1, why, sizeof why, NULL, NULL));
    check("проба http: вторая связь просит 216.239.32.21:80", 1,
          g_opens_n == 2 && !memcmp(g_tx, "CONNECT 216.239.32.21:80 ", 25));
    g_answer_at = 0; g_answer = "HTTP"; g_rx_n = g_rx_off = g_tx_n = 0;
    g_tx_n = 0;
}

/* Освобождение после pthread_join проверяет также LeakSanitizer. */
static void *scratch_worker(void *arg) {
    unsigned char *a = px_scratch(0, 65536), *b = px_scratch(1, 200);
    if (!a || !b || a == b) return NULL;
    a[65535] = 17;
    b[0] = 11;
    b = px_scratch(1, 8192);
    return b && b[0] == 11 && px_scratch(0, 64) == a && a[65535] == 17 ? arg : NULL;
}

int main(void) {
    pthread_t tid;
    int sentinel;
    void *result = NULL;
    if (pthread_create(&tid, NULL, scratch_worker, &sentinel) || pthread_join(tid, &result)) return 2;
    check("UDP: буферы рабочего независимы и переиспользуются", 1, result == &sentinel);
    test_probe();
    test_ss_first_tail();
    test_ss_again_nonce();
    test_socks();
    test_ss2022_ts();
    test_ss2022_big_chunk();
    test_ss_down_room();
    test_vmess_down_room();
    test_vmess_key_fail();
    test_vmess_faults();
    test_vmess_window();
    test_vmess_limit_batch(0);
    test_vmess_limit_batch(1);
    const enum vmess_sec modes[] = { VMESS_AUTO, VMESS_AES128_GCM, VMESS_CHACHA20_POLY1305 };
    for (size_t i = 0; i < sizeof modes / sizeof *modes; i++)
        for (int udp = 0; udp <= 1; udp++)
            for (int incoming = 0; incoming <= 1; incoming++)
                test_vmess_limit(modes[i], udp, incoming);
    test_http_early_bytes();
    test_trojan_udp();
    test_big_dgram();
    test_socks_live();
    test_http_long_auth();
    test_v6_dial();
    test_v6_edge();
    return unit_done("pxdialmatch");
}
