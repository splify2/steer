/* Клиент TLS 1.3 (src/proto/tls/tlsc.c, tlstcp.c) против сервера OpenSSL 3.5.
 *
 *     sh tests/crypt/run.sh        собирает с -Wl,--wrap=getrandom,--wrap=clock_gettime и -lssl -lcrypto
 *     tlscmatch [повторов порчи] [зерно]
 *
 * Части:
 *   1. рукопожатие без сокетов, как в QUIC (SSL_set_quic_tls_cbs): наборы шифров, группы и HelloRetryRequest, виды
 *      ключей сервера, сертификат клиента, билеты, 0-RTT принят и отвергнут, отказы по имени, корню, ALPN. Секреты
 *      каждого уровня сверяются с секретами сервера, куски сообщений — от одного байта;
 *   2. порча: тот же обмен повторяется с тем же зерном случайности и часами, и байты сервера меняются, теряются,
 *      вставляются. Рукопожатие с изменённым байтом не вправе завершиться, а разбор — выйти за буфер (ASan, UBSan);
 *   3. qcssl_tcp на настоящих сокетах: крупная передача, KeyUpdate, набивка и дробление записей, отказы. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include "tlsc.h"
#include "tlsstream.h"

#define OK(x) do { if (!(x)) { fprintf(stderr, "tlscmatch:%d: OpenSSL отказал\n", __LINE__); ERR_print_errors_fp(stderr); exit(2); } } while (0)
static int g_pass, g_bad;
static void check(const char *name, const char *what, int ok) {
    if (ok) g_pass++;
    else { g_bad++; printf("ПРОВАЛ: %s: %s\n", name, what); }
}

/* ---- повторяемые случайность и часы -------------------------------------------------------------- */

static uint64_t g_s = 0x9e3779b97f4a7c15ull, g_seed;                        /* g_seed != 0 — клиент живёт по зерну */
static int64_t g_skew;                                                      /* сдвиг часов билета, с */
static uint32_t rnd(void) { g_s ^= g_s << 13; g_s ^= g_s >> 7; g_s ^= g_s << 17; return (uint32_t)(g_s >> 16); }
ssize_t __real_getrandom(void *, size_t, unsigned);
ssize_t __wrap_getrandom(void *p, size_t n, unsigned fl);
ssize_t __wrap_getrandom(void *p, size_t n, unsigned fl) {
    if (!g_seed) return __real_getrandom(p, n, fl);
    for (size_t i = 0; i < n; i++) { g_seed = g_seed * 6364136223846793005ull + 1442695040888963407ull; ((unsigned char *)p)[i] = (unsigned char)(g_seed >> 56); }
    return (ssize_t)n;
}
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts);
int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    if (g_seed) { ts->tv_sec = 1000 + g_skew; ts->tv_nsec = 0; return 0; }
    const int rc = __real_clock_gettime(id, ts);
    ts->tv_sec += g_skew;
    return rc;
}

/* ---- сертификаты --------------------------------------------------------------------------------- */

enum { K_CA, K_P256, K_P384, K_RSA, K_ED, K_CLI, K_N };
static EVP_PKEY *g_key[K_N];
static X509 *g_ca, *g_leaf[K_N], *g_selfsigned;
static char g_ca_pem[4096];
static struct cr_roots *g_roots;
static unsigned char g_cli_der[2048], g_cli_priv[32];
static size_t g_cli_n;

static X509 *mk(const char *cn, EVP_PKEY *key, X509 *issuer, EVP_PKEY *signer, const char *san, int ca) {
    X509 *x = X509_new();
    OK(X509_set_version(x, 2));
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1 + (long)(rnd() & 0xffffff));
    X509_gmtime_adj(X509_getm_notBefore(x), -86400);
    X509_gmtime_adj(X509_getm_notAfter(x), 86400 * 30);
    X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(x, X509_get_subject_name(issuer ? issuer : x));
    X509_set_pubkey(x, key);
    X509V3_CTX c;
    X509V3_set_ctx_nodb(&c);
    X509V3_set_ctx(&c, x, x, NULL, NULL, 0);
    X509_EXTENSION *e = san ? X509V3_EXT_conf_nid(NULL, &c, NID_subject_alt_name, san) : NULL;
    if (e) { X509_add_ext(x, e, -1); X509_EXTENSION_free(e); }
    if (ca) { e = X509V3_EXT_conf_nid(NULL, &c, NID_basic_constraints, "critical,CA:TRUE"); X509_add_ext(x, e, -1); X509_EXTENSION_free(e); }
    OK(X509_sign(x, signer, EVP_PKEY_get_base_id(signer) == EVP_PKEY_ED25519 ? NULL : EVP_sha256()));
    return x;
}
static void certs(void) {
    static const char SAN[] = "DNS:srv.example.com,IP:192.0.2.7";
    g_key[K_CA] = EVP_EC_gen("P-256");
    g_key[K_P256] = EVP_EC_gen("P-256");
    g_key[K_P384] = EVP_EC_gen("P-384");
    g_key[K_RSA] = EVP_RSA_gen(2048);
    g_key[K_ED] = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    g_key[K_CLI] = EVP_EC_gen("P-256");
    g_ca = mk("tlscmatch root", g_key[K_CA], NULL, g_key[K_CA], NULL, 1);
    for (int i = K_P256; i < K_N; i++) g_leaf[i] = mk("srv", g_key[i], g_ca, g_key[K_CA], SAN, 0);
    g_selfsigned = mk("srv", g_key[K_P256], NULL, g_key[K_P256], SAN, 0);
    BIO *b = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(b, g_ca);
    OK(BIO_read(b, g_ca_pem, sizeof g_ca_pem - 1) > 0);
    BIO_free(b);
    g_roots = cr_roots_pem((unsigned char *)g_ca_pem, strlen(g_ca_pem));
    OK(g_roots);
    unsigned char *p = g_cli_der;
    g_cli_n = (size_t)i2d_X509(g_leaf[K_CLI], &p);
    BIGNUM *d = NULL;
    OK(EVP_PKEY_get_bn_param(g_key[K_CLI], "priv", &d) && BN_bn2binpad(d, g_cli_priv, 32) == 32);
    BN_free(d);
}

/* ---- сервер OpenSSL без сокетов ------------------------------------------------------------------- */

struct item { struct item *next; int level; size_t n; unsigned char d[]; };
struct peer {                                                               /* одно соединение: сервер и клиент */
    SSL *ssl;
    struct tlsc *t;
    struct item *to_cli, *to_srv, *cur;
    int wr, rd, early;                                                      /* уровни OpenSSL; early — ключ 0-RTT у клиента был */
    unsigned char sec[2][4][2][48];                                         /* [сторона][уровень][передача клиента] */
    size_t sec_n[2][4][2];
    unsigned char tick[2][2048], tp[64], peer_cert[32];
    size_t tick_n[2], ticks, tp_n;
    int alert, dead;
};
static void push(struct item **q, int level, const unsigned char *d, size_t n) {
    struct item *i = malloc(sizeof *i + n);
    i->next = NULL; i->level = level; i->n = n;
    memcpy(i->d, d, n);
    while (*q) q = &(*q)->next;
    *q = i;
}
static int s_send(SSL *s, const unsigned char *d, size_t n, size_t *used, void *arg) {
    struct peer *p = arg;
    (void)s;
    push(&p->to_cli, p->wr, d, n);
    *used = n;
    return 1;
}
static int s_recv(SSL *s, const unsigned char **d, size_t *n, void *arg) {
    struct peer *p = arg;
    (void)s;
    *n = 0;
    if (!p->cur && p->to_srv && p->to_srv->level == p->rd) { p->cur = p->to_srv; p->to_srv = p->cur->next; }
    if (p->cur) { *d = p->cur->d; *n = p->cur->n; }
    return 1;
}
static int s_release(SSL *s, size_t n, void *arg) {
    struct peer *p = arg;
    (void)s; (void)n;
    free(p->cur);
    p->cur = NULL;
    return 1;
}
static int s_secret(SSL *s, uint32_t level, int dir, const unsigned char *sec, size_t n, void *arg) {
    struct peer *p = arg;
    (void)s;
    if (dir) p->wr = (int)level; else if (level != OSSL_RECORD_PROTECTION_LEVEL_EARLY) p->rd = (int)level;
    memcpy(p->sec[0][level][!dir], sec, n);
    p->sec_n[0][level][!dir] = n;
    return 1;
}
static int s_params(SSL *s, const unsigned char *d, size_t n, void *arg) {
    struct peer *p = arg;
    (void)s;
    if (n > sizeof p->tp) return 0;
    memcpy(p->tp, d, n);
    p->tp_n = n;
    return 1;
}
static int s_alert(SSL *s, unsigned char code, void *arg) { (void)s; ((struct peer *)arg)->alert = code; return 1; }
static const OSSL_DISPATCH CBS[] = {
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))s_send },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))s_recv },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))s_release },
    { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))s_secret },
    { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))s_params },
    { OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))s_alert },
    { 0, NULL }
};

/* уровни tlsc: INITIAL, EARLY, HANDSHAKE, APP — те же номера, что у OpenSSL */
static int c_secret(void *u, enum tlsc_level level, int tx, const unsigned char *sec, size_t n) {
    struct peer *p = u;
    memcpy(p->sec[1][level][tx], sec, n);
    p->sec_n[1][level][tx] = n;
    if (level == TLSC_EARLY) p->early = 1;
    return 0;
}
static int c_send(void *u, enum tlsc_level level, const unsigned char *m, size_t n) { push(&((struct peer *)u)->to_srv, (int)level, m, n); return 0; }
static void c_ticket(void *u, const unsigned char *rec, size_t n) {
    struct peer *p = u;
    if (n <= sizeof p->tick[0]) { memcpy(p->tick[p->ticks & 1], rec, n); p->tick_n[p->ticks++ & 1] = n; }
}
static const struct tlsc_ops COPS = { c_secret, c_send, c_ticket };

struct conf {
    const char *name, *suites, *groups, *alpn;                              /* у сервера; NULL — умолчание */
    const char *host, *cli_alpn;                                            /* у клиента */
    int key, cli_cert, ask_cert, noroots, early;                            /* early: 0 — не разрешён, 1 — разрешён, 2 — билет был, приём выключен */
    int alert;                                                              /* ожидаемая тревога клиента; 0 — рукопожатие удаётся */
    int srv_alert;                                                          /* или сервера */
    int hrr;
};
static const char *g_srv_alpn;
static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *on, const unsigned char *in, unsigned inlen, void *arg) {
    (void)s; (void)arg;
    if (!strcmp(g_srv_alpn, "-")) return SSL_TLSEXT_ERR_NOACK;
    if (!strcmp(g_srv_alpn, "!")) { *out = (const unsigned char *)"evil"; *on = 4; return SSL_TLSEXT_ERR_OK; }
    static __thread unsigned char w[64];                                    /* OpenSSL держит указатель на выбранное */
    w[0] = (unsigned char)strlen(g_srv_alpn);
    memcpy(w + 1, g_srv_alpn, w[0]);
    return SSL_select_next_proto((unsigned char **)out, on, w, w[0] + 1u, in, inlen) == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_ALERT_FATAL;
}
static int any_cert(int ok, X509_STORE_CTX *c) { (void)ok; (void)c; return 1; }
static SSL_CTX *srv_ctx(const struct conf *c) {
    SSL_CTX *x = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(x, TLS1_3_VERSION);
    OK(SSL_CTX_use_certificate(x, c->key < 0 ? g_selfsigned : g_leaf[c->key]) && SSL_CTX_use_PrivateKey(x, g_key[c->key < 0 ? K_P256 : c->key]));
    OK(SSL_CTX_set_ciphersuites(x, c->suites ? c->suites : "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256"));
    if (c->groups) OK(SSL_CTX_set1_groups_list(x, c->groups));
    SSL_CTX_set_alpn_select_cb(x, alpn_cb, NULL);
    SSL_CTX_set_options(x, SSL_OP_NO_ANTI_REPLAY);
    SSL_CTX_set_session_id_context(x, (const unsigned char *)"t", 1);
    if (c->ask_cert) SSL_CTX_set_verify(x, SSL_VERIFY_PEER, any_cert);
    if (c->early) SSL_CTX_set_max_early_data(x, 0xffffffffu);
    return x;
}
static const unsigned char TP_S[] = "параметры сервера", TP_C[] = "параметры клиента";

static void peer_open(struct peer *p, SSL_CTX *x, const struct conf *c) {
    memset(p, 0, sizeof *p);
    if (x) {
        p->ssl = SSL_new(x);
        OK(SSL_set_quic_tls_cbs(p->ssl, CBS, p) && SSL_set_quic_tls_transport_params(p->ssl, TP_S, sizeof TP_S));
        if (c->early == 1) OK(SSL_set_quic_tls_early_data_enabled(p->ssl, 1));
        SSL_set_accept_state(p->ssl);
    }
    const struct tlsc_conf cf = { .roots = c->noroots ? NULL : g_roots, .host = c->host ? c->host : "srv.example.com",
        .alpn = c->cli_alpn ? c->cli_alpn : "h3", .cert = c->cli_cert ? g_cli_der : NULL, .cert_n = g_cli_n, .key = g_cli_priv, .quic = 1, .tickets = 1 };
    p->t = tlsc_new(&cf, &COPS, p);
    OK(p->t && !tlsc_set_transport(p->t, TP_C, sizeof TP_C));
}
static void drain(struct item **q) { while (*q) { struct item *i = *q; *q = i->next; free(i); } }
static void peer_close(struct peer *p) {
    SSL_free(p->ssl);
    tlsc_free(p->t);
    drain(&p->to_cli); drain(&p->to_srv);
    free(p->cur);
}
/* Гонять обмен, пока есть что передавать. chunk — кусок для клиента, 0 — целиком; log — копия байт сервера. */
static void pump(struct peer *p, size_t chunk, struct item **log) {
    for (int idle = 0; idle < 2 && !p->dead;) {
        idle++;
        ERR_clear_error();
        if (SSL_is_init_finished(p->ssl)) { char b; size_t k; SSL_read_ex(p->ssl, &b, 1, &k); }
        else SSL_do_handshake(p->ssl);
        while (p->to_cli && !p->dead) {
            struct item *i = p->to_cli;
            p->to_cli = i->next;
            idle = 0;
            if (log) push(log, i->level, i->d, i->n);
            for (size_t at = 0; at < i->n && !p->dead;) {
                size_t k = chunk ? 1 + rnd() % chunk : i->n;
                if (k > i->n - at) k = i->n - at;
                unsigned char *copy = malloc(k);                            /* своя куча: ASan видит выход за кусок */
                memcpy(copy, i->d + at, k);
                p->dead = tlsc_input(p->t, (enum tlsc_level)i->level, copy, k) != 0;
                free(copy);
                at += k;
            }
            free(i);
        }
    }
}
static int same_secrets(const struct peer *p, int level) {
    for (int tx = 0; tx < 2; tx++)
        if (!p->sec_n[1][level][tx] || p->sec_n[0][level][tx] != p->sec_n[1][level][tx] ||
            memcmp(p->sec[0][level][tx], p->sec[1][level][tx], p->sec_n[1][level][tx])) return 0;
    return 1;
}

static const struct conf CASE[] = {
    { .name = "AES-128-GCM", .suites = "TLS_AES_128_GCM_SHA256", .key = K_P256 },
    { .name = "AES-256-GCM", .suites = "TLS_AES_256_GCM_SHA384", .key = K_P256 },
    { .name = "ChaCha20-Poly1305", .suites = "TLS_CHACHA20_POLY1305_SHA256", .key = K_P256 },
    { .name = "ключ P-384", .key = K_P384 },
    { .name = "ключ RSA", .key = K_RSA },
    { .name = "ключ Ed25519", .key = K_ED },
    { .name = "ключ Ed25519 и SHA-384", .key = K_ED, .suites = "TLS_AES_256_GCM_SHA384" },
    { .name = "HRR на P-256", .key = K_P256, .groups = "P-256", .hrr = 1 },
    { .name = "HRR на P-384", .key = K_P256, .groups = "P-384", .hrr = 1 },
    { .name = "HRR на P-384, SHA-384", .key = K_RSA, .groups = "P-384", .hrr = 1, .suites = "TLS_AES_256_GCM_SHA384" },
    { .name = "имя — адрес", .key = K_P256, .host = "192.0.2.7" },
    { .name = "несколько ALPN", .key = K_P256, .cli_alpn = "doq,h3" },
    { .name = "сертификат клиента", .key = K_P256, .ask_cert = 1, .cli_cert = 1 },
    { .name = "сертификат клиента, SHA-384, HRR", .key = K_RSA, .ask_cert = 1, .cli_cert = 1, .suites = "TLS_AES_256_GCM_SHA384", .groups = "P-256", .hrr = 1 },
    { .name = "сертификат просят, а его нет", .key = K_P256, .ask_cert = 1 },
    { .name = "сертификат есть, а его не просят", .key = K_P256, .cli_cert = 1 },
    { .name = "без проверки цепочки", .key = -1, .noroots = 1 },
    { .name = "0-RTT", .key = K_P256, .early = 1 },
    { .name = "0-RTT, SHA-384", .key = K_P256, .early = 1, .suites = "TLS_AES_256_GCM_SHA384" },
    { .name = "0-RTT, ChaCha20", .key = K_P256, .early = 1, .suites = "TLS_CHACHA20_POLY1305_SHA256" },
    { .name = "0-RTT отвергнут", .key = K_P256, .early = 2 },
    { .name = "0-RTT и HRR", .key = K_P256, .early = 1, .groups = "P-256", .hrr = 1 },
    { .name = "не то имя", .key = K_P256, .host = "other.example.com", .alert = 48 },
    { .name = "не тот адрес", .key = K_P256, .host = "192.0.2.8", .alert = 48 },
    { .name = "чужой издатель", .key = -1, .alert = 48 },
    { .name = "сервер без ALPN", .key = K_P256, .alpn = "-", .alert = 120 },
    { .name = "сервер выбрал чужой ALPN", .key = K_P256, .alpn = "!", .alert = 47 },
    { .name = "ALPN не сошёлся", .key = K_P256, .alpn = "h2", .srv_alert = 120 },
    { .name = "общей группы нет", .key = K_P256, .groups = "X448", .srv_alert = 40 },
};

static int handshake(const struct conf *c, size_t chunk) {
    struct peer p;
    SSL_CTX *x = srv_ctx(c);
    g_srv_alpn = c->alpn ? c->alpn : "h3";
    peer_open(&p, x, c);
    check(c->name, "ClientHello", !tlsc_start(p.t));
    pump(&p, chunk, NULL);
    if (c->alert || c->srv_alert) {
        check(c->name, "отказ", !tlsc_done(p.t));
        if (c->alert) check(c->name, "код тревоги клиента", tlsc_alert(p.t) == c->alert && tlsc_why(p.t));
        else check(c->name, "код тревоги сервера", p.alert == c->srv_alert);
        if (c->alert && tlsc_alert(p.t) != c->alert) printf("    тревога %d: %s\n", tlsc_alert(p.t), tlsc_why(p.t) ? tlsc_why(p.t) : "-");
        peer_close(&p);
        SSL_CTX_free(x);
        return 0;
    }
    check(c->name, "рукопожатие", tlsc_done(p.t) && SSL_is_init_finished(p.ssl));
    if (!tlsc_done(p.t)) { printf("    тревога %d: %s\n", tlsc_alert(p.t), tlsc_why(p.t) ? tlsc_why(p.t) : "-"); ERR_print_errors_fp(stdout); }
    check(c->name, "секреты рукопожатия", same_secrets(&p, 2));
    check(c->name, "секреты соединения", same_secrets(&p, 3));
    size_t n;
    const unsigned char *tp = tlsc_peer_transport(p.t, &n);
    check(c->name, "параметры сервера", n == sizeof TP_S && !memcmp(tp, TP_S, n));
    check(c->name, "параметры клиента", p.tp_n == sizeof TP_C && !memcmp(p.tp, TP_C, p.tp_n));
    unsigned char h[32], h2[32], *der = NULL;
    const int dn = i2d_X509(c->key < 0 ? g_selfsigned : g_leaf[c->key], &der);
    cr_hash(CR_SHA256, der, (size_t)dn, h2);
    OPENSSL_free(der);
    check(c->name, "отпечаток листа", !tlsc_peer_sha256(p.t, h) && !memcmp(h, h2, 32));
    X509 *cli = SSL_get1_peer_certificate(p.ssl);
    check(c->name, "сертификат клиента у сервера", (cli != NULL) == (c->ask_cert && c->cli_cert) && (!cli || !X509_cmp(cli, g_leaf[K_CLI])));
    X509_free(cli);
    check(c->name, "HelloRetryRequest", c->hrr == (SSL_get_negotiated_group(p.ssl) != NID_X25519));
    check(c->name, "билеты", p.ticks == 2);

    /* Вторая сессия по билету; третья — по нему же, но с другим именем: билет не годится. */
    struct peer q;
    peer_open(&q, x, c);
    if (c->early == 2) SSL_set_max_early_data(q.ssl, 0);
    int r = tlsc_resume(q.t, p.tick[0], p.tick_n[0]);
    check(c->name, "билет принят", r == (c->early != 0));
    check(c->name, "ClientHello с билетом", !tlsc_start(q.t) && q.early == (c->early != 0));
    pump(&q, chunk, NULL);
    check(c->name, "продолжение", tlsc_done(q.t) && tlsc_resumed(q.t) && SSL_session_reused(q.ssl));
    if (!tlsc_done(q.t)) printf("    тревога %d: %s\n", tlsc_alert(q.t), tlsc_why(q.t) ? tlsc_why(q.t) : "-");
    check(c->name, "секреты продолженного соединения", same_secrets(&q, 2) && same_secrets(&q, 3));
    check(c->name, "0-RTT принят, если должен", tlsc_early_accepted(q.t) == (c->early == 1 && !c->hrr));
    if (tlsc_early_accepted(q.t))
        check(c->name, "секрет 0-RTT", q.sec_n[1][1][1] && !memcmp(q.sec[0][1][1], q.sec[1][1][1], q.sec_n[1][1][1]));
    check(c->name, "отпечаток листа из билета", !tlsc_peer_sha256(q.t, h) && !memcmp(h, h2, 32) && !tlsc_peer_cert(q.t, &n));
    peer_close(&q);

    struct conf other = *c;
    other.host = "x.example.com";
    peer_open(&q, NULL, &other);
    check(c->name, "билет чужого имени", tlsc_resume(q.t, p.tick[0], p.tick_n[0]) == -1);
    peer_close(&q);
    other = *c;
    other.noroots = !c->noroots;
    peer_open(&q, NULL, &other);
    check(c->name, "билет соединения без проверки", tlsc_resume(q.t, p.tick[0], p.tick_n[0]) == -1);
    peer_close(&q);
    peer_open(&q, NULL, c);
    check(c->name, "урезанный билет", tlsc_resume(q.t, p.tick[0], p.tick_n[0] - 1) == -1 && tlsc_resume(q.t, p.tick[0], 5) == -1);
    g_skew = 8 * 86400;
    check(c->name, "просроченный билет", tlsc_resume(q.t, p.tick[0], p.tick_n[0]) == -1);
    g_skew = 0;
    peer_close(&q);
    peer_close(&p);
    SSL_CTX_free(x);
    return 0;
}

/* ---- порча ---------------------------------------------------------------------------------------- */

static void mutate(const struct conf *c, unsigned long rounds) {
    struct peer p;
    struct item *log = NULL, *log2 = NULL;
    SSL_CTX *x = srv_ctx(c);
    unsigned char tick[2048];
    size_t tick_n = 0;
    unsigned long done = 0, dead[256] = { 0 };
    g_srv_alpn = "h3";
    for (int second = 0; second < 2; second++) {                            /* полное рукопожатие и продолжение */
        g_seed = 77;
        peer_open(&p, x, c);
        if (second) OK(tlsc_resume(p.t, tick, tick_n) >= 0);
        OK(!tlsc_start(p.t));
        pump(&p, 0, second ? &log2 : &log);
        OK(tlsc_done(p.t));
        if (!second) { tick_n = p.tick_n[0]; memcpy(tick, p.tick[0], tick_n); }
        peer_close(&p);
    }
    for (unsigned long k = 0; k < rounds; k++) {
        const int second = (int)(rnd() & 1);
        struct item *l = second ? log2 : log;
        size_t total = 0, before = 0;
        for (struct item *i = l; i; i = i->next) { total += i->n; if (i->level != TLSC_APP) before += i->n; }
        const int kind = (int)(rnd() % 8);                                  /* 0..5 — байты, 6 — потеря, 7 — вставка */
        const size_t where = rnd() % total, len = 1 + rnd() % 4, where2 = rnd() % total;
        const unsigned char v = (unsigned char)(1u << (rnd() & 7)), w = (unsigned char)rnd();
        g_seed = 77;
        peer_open(&p, NULL, c);
        if (second) tlsc_resume(p.t, tick, tick_n);
        tlsc_start(p.t);
        size_t at = 0;
        int changed = 0;
        for (struct item *i = l; i && !p.dead; at += i->n, i = i->next) {
            unsigned char *b = malloc(i->n + 8);
            size_t n = i->n;
            memcpy(b, i->d, n);
            if (where >= at && where < at + n) {
                const size_t o = where - at;
                if (kind < 6) { b[o] ^= kind < 3 ? v : (unsigned char)(w ? w : 1); }
                else if (kind == 6) { size_t cut = len < n - o ? len : n - o; memmove(b + o, b + o + cut, n - o - cut); n -= cut; }
                else { memmove(b + o + len, b + o, n - o); memset(b + o, w, len); n += len; }
                changed |= i->level != TLSC_APP;
            }
            if (kind == 5 && where2 >= at && where2 < at + i->n && where2 != where && where2 - at < n) { b[where2 - at] ^= v; changed |= i->level != TLSC_APP; }
            unsigned char *tight = malloc(n ? n : 1);
            memcpy(tight, b, n);
            free(b);
            const size_t cut = n ? rnd() % n : 0;
            p.dead = tlsc_input(p.t, (enum tlsc_level)i->level, tight, cut) || tlsc_input(p.t, (enum tlsc_level)i->level, tight + cut, n - cut);
            free(tight);
        }
        if (changed && tlsc_done(p.t)) { check(c->name, "порченое рукопожатие завершилось", 0); printf("    вид %d, байт %zu из %zu (до конца %zu)\n", kind, where, total, before); }
        done += (unsigned long)tlsc_done(p.t);
        dead[tlsc_alert(p.t)]++;
        drain(&p.to_srv);
        tlsc_free(p.t);
    }
    g_seed = 0;
    drain(&log); drain(&log2);
    SSL_CTX_free(x);
    g_pass++;
    printf("tlscmatch: порча «%s»: %lu повторов, завершилось (менялись только билеты) %lu, тревоги:", c->name, rounds, done);
    for (int i = 1; i < 256; i++) if (dead[i]) printf(" %d×%lu", i, dead[i]);
    printf("\n");
}

/* ---- поверх TCP ----------------------------------------------------------------------------------- */

struct tcp { SSL_CTX *x; int fd, mode; size_t got; int ok; };
#define BULK (3u << 20)
static unsigned char pat(size_t i) { return (unsigned char)(i * 31 + (i >> 8) * 7 + (i >> 16)); }
/* Сервер: рукопожатие, приём BULK байт, отдача стольких же; по дороге — смена ключей в обе стороны. */
static void *tcp_srv(void *arg) {
    struct tcp *a = arg;
    SSL *s = SSL_new(a->x);
    static __thread unsigned char b[20000];
    SSL_set_fd(s, a->fd);
    if (a->mode & 1) { SSL_set_block_padding(s, 4096); SSL_set_max_send_fragment(s, 700); }
    a->ok = 1;
    if (SSL_accept(s) != 1) { a->ok = 0; goto out; }
    while (a->got < BULK) {
        const int n = SSL_read(s, b, sizeof b);
        if (n <= 0) { a->ok = 0; goto out; }
        for (int i = 0; i < n; i++) if (b[i] != pat(a->got + (size_t)i)) a->ok = 0;
        a->got += (size_t)n;
        if (a->mode & 2 && rnd() % 16 == 0) SSL_key_update(s, rnd() & 1 ? SSL_KEY_UPDATE_REQUESTED : SSL_KEY_UPDATE_NOT_REQUESTED);
    }
    for (size_t at = 0; at < BULK;) {
        size_t n = 1 + rnd() % sizeof b;
        if (n > BULK - at) n = BULK - at;
        for (size_t i = 0; i < n; i++) b[i] = pat(at + i);
        if (SSL_write(s, b, (int)n) != (int)n) { a->ok = 0; goto out; }
        at += n;
        if (a->mode & 2 && rnd() % 16 == 0) SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED);
    }
    if (a->mode & 4) {                                                       /* первым закрывается клиент */
        const int n = SSL_read(s, b, sizeof b);
        a->ok &= n == 0 && SSL_get_error(s, n) == SSL_ERROR_ZERO_RETURN;     /* close_notify дошёл */
    } else {                                                                 /* дождаться, пока закроется клиент: иначе его ответ на смену */
        SSL_do_handshake(s);                                                 /* отложенный KeyUpdate, иначе close_notify не уйдёт */
        SSL_shutdown(s);                                                     /* ключа встретит закрытый сокет, и ядро сбросит хвост данных */
        while (read(a->fd, b, sizeof b) > 0) {}
    }
out:
    ERR_clear_error();
    SSL_free(s);
    close(a->fd);
    return NULL;
}
static void tcp_case(const char *name, const struct conf *c, int mode, const char *host, const char *alpn, const char *pem, int want) {
    int sv[2], small = 8192;
    pthread_t th;
    OK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    if (mode & 1) for (int i = 0; i < 2; i++) setsockopt(sv[i], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
    struct tcp a = { .x = srv_ctx(c), .fd = sv[0], .mode = mode };
    g_srv_alpn = c->alpn ? c->alpn : "xsteer/2";
    pthread_create(&th, NULL, tcp_srv, &a);
    const int fd = qcssl_tcp(sv[1], host, alpn, pem, "/nonexistent");
    check(name, "исход рукопожатия", (fd >= 0) == want);
    if (fd >= 0) {
        static unsigned char b[50000];
        size_t up = 0, down = 0;
        int bad = 0;
        while (down < BULK) {
            struct pollfd f = { .fd = fd, .events = (short)(POLLIN | (up < BULK ? POLLOUT : 0)) };
            if (poll(&f, 1, 20000) <= 0) { bad = 1; break; }
            if (f.revents & POLLOUT) {
                size_t n = 1 + rnd() % sizeof b;
                if (n > BULK - up) n = BULK - up;
                for (size_t i = 0; i < n; i++) b[i] = pat(up + i);
                const ssize_t k = write(fd, b, n);
                if (k > 0) up += (size_t)k;
                else if (errno != EAGAIN) { bad = 1; break; }
            }
            if (f.revents & POLLIN) {
                const ssize_t k = read(fd, b, sizeof b);
                if (k <= 0) { bad = 1; break; }
                for (ssize_t i = 0; i < k; i++) bad |= b[i] != pat(down + (size_t)i);
                down += (size_t)k;
            }
        }
        check(name, "данные в обе стороны", !bad && down == BULK);
        if (!(mode & 4)) {
            struct pollfd f = { .fd = fd, .events = POLLIN };
            char z;
            check(name, "конец потока вслед за сервером", poll(&f, 1, 5000) == 1 && read(fd, &z, 1) == 0);
        }
        close(fd);
    }
    pthread_join(th, NULL);
    check(name, "сервер доволен", a.ok == want);
    SSL_CTX_free(a.x);
}
static void tcp(void) {
    static const struct conf base = { .key = K_P256 }, chacha = { .key = K_RSA, .suites = "TLS_CHACHA20_POLY1305_SHA256" },
        sha384 = { .key = K_P384, .suites = "TLS_AES_256_GCM_SHA384", .groups = "P-384" }, alien = { .key = -1 },
        noalpn = { .key = K_P256, .alpn = "-" }, ask = { .key = K_P256, .ask_cert = 1 };
    tcp_case("TCP: AES-128-GCM", &base, 0, "srv.example.com", "xsteer/2", g_ca_pem, 1);
    tcp_case("TCP: первым закрывает клиент", &base, 4, "srv.example.com", "xsteer/2", g_ca_pem, 1);
    tcp_case("TCP: ChaCha20, набивка, мелкие записи", &chacha, 1, "srv.example.com", "xsteer/2", g_ca_pem, 1);
    tcp_case("TCP: AES-256-GCM, HRR, смена ключей", &sha384, 2, "192.0.2.7", "xsteer/2", g_ca_pem, 1);
    tcp_case("TCP: ChaCha20, смена ключей, набивка", &chacha, 3, "srv.example.com", "xsteer/2", g_ca_pem, 1);
    tcp_case("TCP: сервер просит сертификат", &ask, 0, "srv.example.com", "xsteer/2", g_ca_pem, 1);
    tcp_case("TCP: чужой издатель", &alien, 0, "srv.example.com", "xsteer/2", g_ca_pem, 0);
    tcp_case("TCP: не то имя", &base, 0, "other.example.com", "xsteer/2", g_ca_pem, 0);
    tcp_case("TCP: сервер без ALPN", &noalpn, 0, "srv.example.com", "xsteer/2", g_ca_pem, 0);
    int sv[2];
    OK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
    check("TCP: корней нет", "отказ", qcssl_tcp(sv[1], "srv.example.com", "xsteer/2", NULL, "/nonexistent") == -1);
    close(sv[0]);
    /* Мусор вместо сервера: ни зависания, ни выхода за буфер. */
    for (int k = 0; k < 300; k++) {
        unsigned char junk[600];
        const size_t n = 1 + rnd() % sizeof junk;
        for (size_t i = 0; i < n; i++) junk[i] = (unsigned char)rnd();
        if (k & 1) { junk[0] = (unsigned char)(20 + rnd() % 5); if (n > 4) { junk[3] = 0; junk[4] = (unsigned char)(rnd() % 64); } }
        OK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
        OK(write(sv[0], junk, n) == (ssize_t)n);
        shutdown(sv[0], SHUT_WR);
        if (qcssl_tcp(sv[1], "srv.example.com", "xsteer/2", g_ca_pem, NULL) != -1) check("TCP: мусор", "отказ", 0);
        close(sv[0]);
    }
}

int main(int argc, char **argv) {
    const unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 0) : 3000;
    if (argc > 2) g_s ^= strtoull(argv[2], NULL, 0) * 0x2545f4914f6cdd1dull;
    signal(SIGPIPE, SIG_IGN);
    certs();
    for (size_t i = 0; i < sizeof CASE / sizeof CASE[0]; i++)
        for (size_t chunk = 0; chunk < 100; chunk = chunk ? chunk * 40 : 1) handshake(&CASE[i], chunk);
    static const struct conf M[] = {
        { .name = "P-256, 0-RTT", .key = K_P256, .early = 1, .suites = "TLS_AES_128_GCM_SHA256" },
        { .name = "RSA, SHA-384, HRR", .key = K_RSA, .groups = "P-384", .suites = "TLS_AES_256_GCM_SHA384" },
        { .name = "Ed25519, сертификат клиента", .key = K_ED, .ask_cert = 1, .cli_cert = 1 },
    };
    for (size_t i = 0; i < sizeof M / sizeof M[0]; i++) mutate(&M[i], rounds);
    tcp();
    printf("tlscmatch: %d проверок прошло, %d — нет\n", g_pass, g_bad);
    for (int i = 0; i < K_N; i++) { EVP_PKEY_free(g_key[i]); X509_free(g_leaf[i]); }
    X509_free(g_ca);
    X509_free(g_selfsigned);
    cr_roots_free(g_roots);
    return g_bad != 0;
}
