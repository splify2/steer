/* Клиент TLS 1.3 без ввода-вывода — договор и доводы в tlsc.h.
 *
 * Устройство. Состояния идут в порядке RFC 8446, приложение A.1. Всё, что нужно только рукопожатию (закрытые
 * ключи, секреты, транскрипт, сам ClientHello), лежит в struct hs и затирается с окончанием рукопожатия; у
 * соединения остаются секреты трафика (TCP: из них следуют KeyUpdate), секрет возобновления и лист сервера.
 *
 * Хеш транскрипта выбирает набор шифров, а он известен только из ServerHello, поэтому до ответа хранится сам
 * ClientHello, а не его хеш. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "tlsc.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <time.h>

enum { A_UNEXPECTED = 10, A_HANDSHAKE = 40, A_BADCERT = 42, A_ILLEGAL = 47, A_UNKNOWN_CA = 48, A_DECODE = 50, A_DECRYPT = 51,
       A_VERSION = 70, A_INTERNAL = 80, A_MISSING = 109, A_UNSUPPORTED = 110, A_NO_ALPN = 120 };
enum { M_CH = 1, M_SH = 2, M_TICKET = 4, M_EE = 8, M_CERT = 11, M_CR = 13, M_CV = 15, M_FIN = 20, M_KEYUP = 24, M_HASH = 254 };
enum { X_SNI = 0, X_GROUPS = 10, X_SIGALG = 13, X_ALPN = 16, X_PSK = 41, X_EARLY = 42, X_VERSIONS = 43, X_COOKIE = 44,
       X_PSKMODES = 45, X_SHARE = 51, X_QUIC = 57 };
enum { G_P256 = 23, G_P384 = 24, G_X25519 = 29 };
enum { S_NEW, S_SH, S_EE, S_CERT_CR, S_CERT, S_CV, S_FIN, S_DONE, S_DEAD };

#define HMAX 48                                 /* SHA-384 — длиннейший хеш наших наборов */
#define MSG_MAX 65536                           /* сообщение сервера: самые длинные цепочки — десяток КБ */
#define CHAIN_MAX 16
#define TICKET_MAX 8192
#define TICKET_LIFE (7 * 86400)                 /* RFC 8446, 4.6.1 */

struct ticket {                                 /* запись билета: только для этого процесса, порядок байт свой */
    uint32_t life, age_add;
    int64_t at;                                 /* получен, мс монотонных часов */
    uint16_t suite, id_n;
    unsigned char early;
    unsigned char psk[HMAX], bind[32], leaf[32];
    unsigned char id[];
};

struct hs {
    unsigned char x[32], ec[CR_EC_MAX];         /* закрытые ключи X25519 и кривой из HelloRetryRequest */
    unsigned char ec_pub[2 * CR_EC_MAX + 1];
    unsigned char secret[HMAX];                 /* текущая ступень расписания: early, handshake, master */
    unsigned char c_hs[HMAX], s_hs[HMAX], cert_h[HMAX];
    unsigned char random[32];
    struct cr_hash tr;
    unsigned char *ch, *cookie;                 /* ClientHello до ответа сервера */
    size_t ch_n;
    uint16_t cookie_n, group, hrr_suite;
    unsigned char have_tr, hrr, ask_cert, cr_p256;
    unsigned char *chain;                       /* тело Certificate до CertificateVerify */
    size_t chain_n;
};

struct tlsc {
    const struct tlsc_ops *ops;
    void *user;
    const struct cr_roots *roots;
    char *host, *alpn;
    unsigned char *cert, *tp, *peer_tp, *peer;
    size_t cert_n, tp_n, peer_tp_n, peer_n;
    unsigned char *in;                          /* недособранное сообщение сервера */
    size_t in_n, in_cap;
    struct ticket *tk;
    struct hs *hs;
    const char *why;
    uint16_t suite;
    unsigned char state, level, alert, md, quic, tickets, early, early_ok, resumed, have_leaf, sni;
    unsigned char bind[32], leaf[32], key[32];
    unsigned char c_ap[HMAX], s_ap[HMAX], res[HMAX];
};

static int die(struct tlsc *t, unsigned char alert, const char *why) {
    if (t->state != S_DEAD) { t->state = S_DEAD; t->alert = alert; t->why = why; }
    return -1;
}
#define BAD(alert, why) return die(t, alert, why)

/* ---- запись и чтение полей ----------------------------------------------------------------------- */

struct out { unsigned char *p; size_t n, cap; };                    /* cap рассчитан заранее; перебор — ошибка в расчёте */
static void put(struct out *o, const void *d, size_t n) {
    if (n && o->n <= o->cap && n <= o->cap - o->n) memcpy(o->p + o->n, d, n);
    o->n = n > o->cap ? o->cap + 1 : o->n + n;
}
static void num(struct out *o, size_t v, int k) {
    unsigned char b[4];
    for (int i = 0; i < k; i++) b[i] = (unsigned char)(v >> (8 * (k - 1 - i)));
    put(o, b, (size_t)k);
}
/* Вложенный блок с длиной из k байт: open отдаёт место, shut записывает длину. */
static size_t open_n(struct out *o, int k) { num(o, 0, k); return o->n; }
static void shut(struct out *o, size_t at, int k) {
    if (o->n > o->cap) return;
    const size_t len = o->n - at;
    for (int i = 0; i < k; i++) o->p[at - (size_t)k + (size_t)i] = (unsigned char)(len >> (8 * (k - 1 - i)));
}
static size_t ext(struct out *o, unsigned id) { num(o, id, 2); return open_n(o, 2); }

struct rd { const unsigned char *p; size_t n; };
static int take(struct rd *r, size_t n, const unsigned char **p) {
    if (r->n < n) return -1;
    *p = r->p;
    r->p += n;
    r->n -= n;
    return 0;
}
static int get(struct rd *r, int k, size_t *v) {
    const unsigned char *p;
    if (take(r, (size_t)k, &p)) return -1;
    for (*v = 0; k--; p++) *v = *v << 8 | *p;
    return 0;
}
/* Блок с длиной из k байт. */
static int sub(struct rd *r, int k, struct rd *v) {
    if (get(r, k, &v->n)) return -1;
    return take(r, v->n, &v->p);
}

/* ---- расписание ключей (RFC 8446, 7.1) ------------------------------------------------------------ */

static int label(int md, const unsigned char *secret, size_t secret_n, const char *name, const unsigned char *ctx, size_t ctx_n,
                 unsigned char *out, size_t out_n) {
    unsigned char b[2 + 1 + 6 + 32 + 1 + HMAX];
    struct out o = { b, 0, sizeof b };
    const size_t name_n = strlen(name);
    num(&o, out_n, 2);
    num(&o, 6 + name_n, 1);
    put(&o, "tls13 ", 6);
    put(&o, name, name_n);
    num(&o, ctx_n, 1);
    put(&o, ctx, ctx_n);
    return o.n > o.cap ? -1 : cr_hkdf_expand(md, secret, secret_n, b, o.n, out, out_n);
}
int tlsc_expand(int md, const unsigned char *secret, size_t secret_n, const char *name, unsigned char *out, size_t out_n) {
    return label(md, secret, secret_n, name, NULL, 0, out, out_n);
}
static int suite_md(unsigned suite) { return suite == TLSC_AES256_GCM ? CR_SHA384 : CR_SHA256; }

/* Derive-Secret от хеша th. */
static void derive(int md, const unsigned char *secret, const char *name, const unsigned char *th, unsigned char *out) {
    const size_t h = cr_hash_len(md);
    label(md, secret, h, name, th, h, out, h);
}
/* Следующая ступень: HKDF-Extract(Derive-Secret(secret, "derived", ""), ikm). ikm NULL — нули. */
static void step(int md, unsigned char *secret, const unsigned char *ikm, size_t ikm_n) {
    static const unsigned char zero[HMAX];
    unsigned char e[HMAX], salt[HMAX];
    const size_t h = cr_hash_len(md);
    cr_hash(md, NULL, 0, e);
    derive(md, secret, "derived", e, salt);
    if (ikm) cr_hmac(md, salt, h, ikm, ikm_n, secret);
    else cr_hmac(md, salt, h, zero, h, secret);
    cr_wipe(salt, sizeof salt);
}
static void early_secret(int md, const unsigned char *psk, unsigned char *out) {
    static const unsigned char zero[HMAX];
    const size_t h = cr_hash_len(md);
    cr_hmac(md, zero, h, psk ? psk : zero, h, out);
}
static void finished(int md, const unsigned char *base, const unsigned char *th, unsigned char *out) {
    unsigned char k[HMAX];
    const size_t h = cr_hash_len(md);
    label(md, base, h, "finished", NULL, 0, k, h);
    cr_hmac(md, k, h, th, h, out);
    cr_wipe(k, sizeof k);
}
static void tr_hash(const struct hs *s, unsigned char *out) {
    struct cr_hash c = s->tr;
    cr_hash_final(&c, out);
}

/* ---- заведение ----------------------------------------------------------------------------------- */

static void *dup_n(const void *p, size_t n) {
    void *q = malloc(n ? n : 1);
    if (q && n) memcpy(q, p, n);
    return q;
}
static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static void hs_free(struct tlsc *t) {
    struct hs *s = t->hs;
    if (!s) return;
    free(s->ch);
    free(s->cookie);
    free(s->chain);
    cr_wipe(s, sizeof *s);
    free(s);
    t->hs = NULL;
}
static void tk_free(struct ticket *k) {
    if (k) cr_wipe(k, sizeof *k);
    free(k);
}
void tlsc_free(struct tlsc *t) {
    if (!t) return;
    hs_free(t);
    tk_free(t->tk);
    free(t->host); free(t->alpn); free(t->cert); free(t->tp); free(t->peer_tp); free(t->peer); free(t->in);
    cr_wipe(t, sizeof *t);
    free(t);
}

/* Список ALPN «a,b» по одному. 0 — кончился. */
static size_t alpn_next(const char **p, const char **one) {
    while (**p == ',') (*p)++;
    *one = *p;
    const size_t n = strcspn(*p, ",");
    *p += n;
    return n;
}

struct tlsc *tlsc_new(const struct tlsc_conf *cf, const struct tlsc_ops *ops, void *user) {
    struct tlsc *t = calloc(1, sizeof *t);
    if (!t) return NULL;
    unsigned char ip[16];
    const size_t host_n = cf->host ? strlen(cf->host) : 0;
    t->ops = ops;
    t->user = user;
    t->roots = cf->roots;
    t->quic = cf->quic;
    t->tickets = cf->tickets;
    if (!(t->hs = calloc(1, sizeof *t->hs))) goto fail;
    if (host_n) {
        if (host_n > 255 || !(t->host = dup_n(cf->host, host_n + 1))) goto fail;
        t->sni = inet_pton(AF_INET, t->host, ip) != 1 && inet_pton(AF_INET6, t->host, ip) != 1;
    } else if (t->roots) goto fail;             /* проверять цепочку, не зная имени, — значит не проверять ничего */
    if (cf->alpn && *cf->alpn) {
        const char *p = cf->alpn, *one;
        if (!(t->alpn = dup_n(cf->alpn, strlen(cf->alpn) + 1))) goto fail;
        for (size_t n; (n = alpn_next(&p, &one)) != 0;) if (n > 255) goto fail;
    }
    if (cf->cert && cf->key) {
        if (!(t->cert = dup_n(cf->cert, cf->cert_n))) goto fail;
        t->cert_n = cf->cert_n;
        memcpy(t->key, cf->key, 32);
    }
    /* К чему привязан билет: имя, ALPN и то, проверялась ли цепочка. */
    struct cr_hash h;
    const unsigned char kind[2] = { t->roots != NULL, t->quic };
    cr_hash_init(&h, CR_SHA256);
    cr_hash_update(&h, kind, 2);
    if (t->host) cr_hash_update(&h, t->host, host_n + 1);
    if (t->alpn) cr_hash_update(&h, t->alpn, strlen(t->alpn));
    cr_hash_final(&h, t->bind);
    return t;
fail:
    tlsc_free(t);
    return NULL;
}

int tlsc_set_transport(struct tlsc *t, const unsigned char *p, size_t n) {
    if (n > 4096) return -1;
    free(t->tp);
    t->tp = dup_n(p, n);
    t->tp_n = t->tp ? n : 0;
    return t->tp ? 0 : -1;
}

int tlsc_resume(struct tlsc *t, const unsigned char *rec, size_t n) {
    struct ticket k;
    if (t->state != S_NEW || !t->tickets || n < sizeof k) return -1;
    memcpy(&k, rec, sizeof k);
    const int64_t age = now_ms() - k.at;
    const int ok = n == sizeof k + k.id_n && k.id_n && age >= 0 && age < (int64_t)k.life * 1000 && !memcmp(k.bind, t->bind, 32);
    const int early = ok && k.early && t->quic;
    cr_wipe(&k, sizeof k);
    if (!ok) return -1;
    tk_free(t->tk);
    if (!(t->tk = dup_n(rec, n))) return -1;
    t->early = (unsigned char)early;
    return early;
}

/* ---- ClientHello --------------------------------------------------------------------------------- */

/* Какой шифр у этого процессора быстрее; STEER_CIPHER=aes|chacha — для сравнения на месте, как в reality.c. */
static int aes_first(void) {
    const char *env = getenv("STEER_CIPHER");
    if (env && !strcmp(env, "aes")) return 1;
    if (env && !strcmp(env, "chacha")) return 0;
    return (cr_cpu() & CR_CPU_AES) != 0;
}

/* Собрать и отправить: первый или, после HelloRetryRequest, второй. */
static int hello(struct tlsc *t) {
    struct hs *s = t->hs;
    unsigned char pub[32], th[HMAX], b[HMAX];
    const char *p, *one;
    const size_t host_n = t->sni ? strlen(t->host) : 0, alpn_n = t->alpn ? strlen(t->alpn) : 0;
    size_t cap = 512 + host_n + 2 * alpn_n + t->tp_n + s->cookie_n + (t->tk ? t->tk->id_n + HMAX + 16u : 0), at, in, body, n;
    struct out o = { malloc(cap), 0, cap };
    if (!o.p) BAD(A_INTERNAL, "нет памяти");
    num(&o, M_CH, 1);
    body = open_n(&o, 3);
    num(&o, 0x0303, 2);
    put(&o, s->random, 32);
    num(&o, 0, 1);                                                  /* legacy_session_id: в QUIC обязан быть пуст */
    static const unsigned char aes[6] = { 0x13, 0x01, 0x13, 0x02, 0x13, 0x03 }, chacha[6] = { 0x13, 0x03, 0x13, 0x01, 0x13, 0x02 };
    num(&o, 6, 2);
    put(&o, aes_first() ? aes : chacha, 6);
    num(&o, 0x0100, 2);                                             /* без сжатия */
    const size_t exts = open_n(&o, 2);
    if (host_n) {
        at = ext(&o, X_SNI);
        num(&o, host_n + 3, 2);
        num(&o, 0, 1);
        num(&o, host_n, 2);
        put(&o, t->host, host_n);
        shut(&o, at, 2);
    }
    at = ext(&o, X_GROUPS);
    put(&o, "\0\6\0\x1d\0\x17\0\x18", 8);
    shut(&o, at, 2);
    /* ECDSA P-256 и P-384, RSA-PSS, Ed25519; RSA PKCS#1 — только для подписей внутри сертификатов. */
    at = ext(&o, X_SIGALG);
    put(&o, "\0\x14\4\3\x8\4\5\3\x8\5\x8\6\x8\7\4\1\5\1\6\1", 20);
    num(&o, 0x0603, 2);
    shut(&o, at, 2);
    if (alpn_n) {
        at = ext(&o, X_ALPN);
        in = open_n(&o, 2);
        for (p = t->alpn; (n = alpn_next(&p, &one)) != 0;) { num(&o, n, 1); put(&o, one, n); }
        shut(&o, in, 2);
        shut(&o, at, 2);
    }
    at = ext(&o, X_VERSIONS);
    put(&o, "\2\3\4", 3);
    shut(&o, at, 2);
    at = ext(&o, X_SHARE);
    in = open_n(&o, 2);
    num(&o, s->group, 2);
    if (s->group == G_X25519) {
        cr_x25519_base(pub, s->x);
        num(&o, 32, 2);
        put(&o, pub, 32);
    } else {
        n = 2 * cr_ec_size(s->group == G_P256 ? CR_P256 : CR_P384) + 1;
        num(&o, n, 2);
        put(&o, s->ec_pub, n);
    }
    shut(&o, in, 2);
    shut(&o, at, 2);
    if (s->cookie_n) {
        at = ext(&o, X_COOKIE);
        num(&o, s->cookie_n, 2);
        put(&o, s->cookie, s->cookie_n);
        shut(&o, at, 2);
    }
    if (t->quic) {
        at = ext(&o, X_QUIC);
        put(&o, t->tp, t->tp_n);
        shut(&o, at, 2);
    }
    if (t->tickets) {
        at = ext(&o, X_PSKMODES);
        put(&o, "\1\1", 2);                                         /* только psk_dhe_ke: без прямой секретности не продолжаем */
        shut(&o, at, 2);
    }
    if (t->early) { at = ext(&o, X_EARLY); shut(&o, at, 2); }
    if (t->tk) {                                                    /* последним: подпись PSK накрывает всё до неё */
        const struct ticket *k = t->tk;
        const int md = suite_md(k->suite);
        const size_t h = cr_hash_len(md);
        at = ext(&o, X_PSK);
        num(&o, k->id_n + 6u, 2);
        num(&o, k->id_n, 2);
        put(&o, k->id, k->id_n);
        num(&o, (uint32_t)(now_ms() - k->at) + k->age_add, 4);
        const size_t cut = o.n;
        num(&o, h + 1, 2);
        num(&o, h, 1);
        memset(b, 0, sizeof b);
        put(&o, b, h);
        shut(&o, at, 2);
        shut(&o, exts, 2);
        shut(&o, body, 3);
        if (o.n <= o.cap) {
            unsigned char early[HMAX], bk[HMAX];
            struct cr_hash c;
            if (s->have_tr) c = s->tr; else cr_hash_init(&c, md);
            cr_hash_update(&c, o.p, cut);
            cr_hash_final(&c, th);
            early_secret(md, k->psk, early);
            cr_hash(md, NULL, 0, b);
            derive(md, early, "res binder", b, bk);
            finished(md, bk, th, o.p + cut + 3);
            cr_wipe(early, sizeof early);
            cr_wipe(bk, sizeof bk);
        }
    } else {
        shut(&o, exts, 2);
        shut(&o, body, 3);
    }
    if (o.n > o.cap) { free(o.p); BAD(A_INTERNAL, "ClientHello не уместился"); }
    if (s->have_tr) cr_hash_update(&s->tr, o.p, o.n);
    t->state = S_SH;
    int rc = t->ops->send(t->user, TLSC_INITIAL, o.p, o.n);
    if (!rc && t->early) {
        unsigned char early[HMAX], sec[HMAX];
        const int md = suite_md(t->tk->suite);
        t->suite = t->tk->suite;
        cr_hash(md, o.p, o.n, th);
        early_secret(md, t->tk->psk, early);
        derive(md, early, "c e traffic", th, sec);
        rc = t->ops->secret(t->user, TLSC_EARLY, 1, sec, cr_hash_len(md));
        cr_wipe(early, sizeof early);
        cr_wipe(sec, sizeof sec);
    }
    if (s->have_tr) free(o.p);
    else { s->ch = o.p; s->ch_n = o.n; }
    if (rc) BAD(A_INTERNAL, "ClientHello не отправлен");
    return 0;
}

int tlsc_start(struct tlsc *t) {
    struct hs *s = t->hs;
    if (t->state != S_NEW || (t->quic && !t->tp)) BAD(A_INTERNAL, "рукопожатие начато не вовремя");
    if (cr_random(s->random, 32) || cr_random(s->x, 32)) BAD(A_INTERNAL, "нет случайных чисел");
    s->group = G_X25519;
    return hello(t);
}

/* ---- ответ сервера ------------------------------------------------------------------------------- */

static const unsigned char HRR[32] = {          /* SHA-256("HelloRetryRequest") */
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c };

/* Общий секрет: 0 — готов, длина в *n. */
static int shared(const struct hs *s, const struct rd *peer, unsigned char *out, size_t *n) {
    if (s->group == G_X25519) {
        *n = 32;
        if (peer->n != 32) return -1;
        cr_x25519(out, s->x, peer->p);
        static const unsigned char zero[32];
        return cr_verdict(cr_diff(out, zero, 32)) ? 0 : -1;         /* точка малого порядка: секрет известен всем */
    }
    const int curve = s->group == G_P256 ? CR_P256 : CR_P384;
    *n = cr_ec_size(curve);
    return cr_ecdh(curve, s->ec, peer->p, peer->n, out);
}

static int retry(struct tlsc *t, size_t suite, int have_group, size_t group, const struct rd *cookie, const unsigned char *msg, size_t n) {
    struct hs *s = t->hs;
    unsigned char h[HMAX + 4] = { M_HASH, 0, 0, 0 };
    if (s->hrr) BAD(A_UNEXPECTED, "второй HelloRetryRequest");
    if (!have_group && !cookie->n) BAD(A_ILLEGAL, "HelloRetryRequest ничего не меняет");
    if (have_group) {
        const int curve = group == G_P256 ? CR_P256 : group == G_P384 ? CR_P384 : 0;
        if (!curve) BAD(A_ILLEGAL, "HelloRetryRequest с группой, которую не предлагали");
        if (cr_ec_keygen(curve, s->ec, s->ec_pub)) BAD(A_INTERNAL, "нет случайных чисел");
        s->group = (uint16_t)group;
    }
    if (cookie->n) {
        if (!(s->cookie = dup_n(cookie->p, cookie->n))) BAD(A_INTERNAL, "нет памяти");
        s->cookie_n = (uint16_t)cookie->n;
    }
    s->hrr = 1;
    s->hrr_suite = (uint16_t)suite;
    t->md = (unsigned char)suite_md((unsigned)suite);
    h[3] = (unsigned char)cr_hash_len(t->md);
    cr_hash(t->md, s->ch, s->ch_n, h + 4);
    cr_hash_init(&s->tr, t->md);
    cr_hash_update(&s->tr, h, 4u + h[3]);
    cr_hash_update(&s->tr, msg, n);
    s->have_tr = 1;
    t->early = 0;                                                   /* 0-RTT на этом кончился: RFC 8446, 4.2.10 */
    if (t->tk && suite_md(t->tk->suite) != t->md) { tk_free(t->tk); t->tk = NULL; }
    return hello(t);
}

static int server_hello(struct tlsc *t, const unsigned char *msg, size_t n) {
    struct hs *s = t->hs;
    struct rd r = { msg + 4, n - 4 }, sid, xs, x, share = { 0, 0 }, cookie = { 0, 0 };
    const unsigned char *rnd;
    size_t ver, suite, comp, id, v = 0, group = 0;
    unsigned seen = 0;
    if (get(&r, 2, &ver) || take(&r, 32, &rnd) || sub(&r, 1, &sid) || get(&r, 2, &suite) || get(&r, 1, &comp) || sub(&r, 2, &xs) || r.n)
        BAD(A_DECODE, "ServerHello не разобрался");
    if (ver != 0x0303 || sid.n || comp) BAD(A_ILLEGAL, "ServerHello с чужими полями");
    const int hrr = !memcmp(rnd, HRR, 32);
    while (xs.n) {
        if (get(&xs, 2, &id) || sub(&xs, 2, &x)) BAD(A_DECODE, "ServerHello не разобрался");
        const unsigned bit = id == X_VERSIONS ? 1 : id == X_SHARE ? 2 : id == X_PSK && t->tk && !hrr ? 4 : id == X_COOKIE && hrr ? 8 : 0;
        if (!bit) BAD(A_UNSUPPORTED, "ServerHello с расширением, которого не предлагали");
        if (seen & bit) BAD(A_ILLEGAL, "ServerHello с повтором расширения");
        seen |= bit;
        if (bit == 1) { if (get(&x, 2, &v)) BAD(A_DECODE, "ServerHello не разобрался"); }
        else if (bit == 2) { if (get(&x, 2, &group) || (!hrr && (sub(&x, 2, &share) || !share.n))) BAD(A_DECODE, "ServerHello не разобрался"); }
        else if (bit == 8) { if (sub(&x, 2, &cookie) || !cookie.n) BAD(A_DECODE, "ServerHello не разобрался"); }
        else if (get(&x, 2, &id)) BAD(A_DECODE, "ServerHello не разобрался");
        else if (id) BAD(A_ILLEGAL, "сервер выбрал PSK, которого не предлагали");
        if (x.n) BAD(A_DECODE, "ServerHello не разобрался");
    }
    if (v != 0x0304) BAD(seen & 1 ? A_ILLEGAL : A_VERSION, "сервер не говорит на TLS 1.3");
    if (suite != TLSC_AES128_GCM && suite != TLSC_AES256_GCM && suite != TLSC_CHACHA) BAD(A_ILLEGAL, "сервер выбрал шифр, которого не предлагали");
    if (hrr) return retry(t, suite, (seen & 2) != 0, group, &cookie, msg, n);

    if (s->hrr && suite != s->hrr_suite) BAD(A_ILLEGAL, "сервер сменил шифр после HelloRetryRequest");
    if (!(seen & 2)) BAD(A_MISSING, "ServerHello без key_share");
    if (group != s->group) BAD(A_ILLEGAL, "сервер ответил на чужой группе");
    t->resumed = (seen & 4) != 0;
    if (t->resumed && suite_md(t->tk->suite) != suite_md((unsigned)suite)) BAD(A_ILLEGAL, "сервер принял PSK с другим хешем");
    t->suite = (uint16_t)suite;
    t->md = (unsigned char)suite_md((unsigned)suite);
    if (!s->have_tr) {
        cr_hash_init(&s->tr, t->md);
        cr_hash_update(&s->tr, s->ch, s->ch_n);
        s->have_tr = 1;
    }
    free(s->ch);
    s->ch = NULL;
    cr_hash_update(&s->tr, msg, n);

    unsigned char dh[CR_EC_MAX], th[HMAX];
    size_t dh_n;
    const size_t h = cr_hash_len(t->md);
    if (shared(s, &share, dh, &dh_n)) { cr_wipe(dh, sizeof dh); BAD(A_ILLEGAL, "негодный открытый ключ сервера"); }
    early_secret(t->md, t->resumed ? t->tk->psk : NULL, s->secret);
    step(t->md, s->secret, dh, dh_n);
    cr_wipe(dh, sizeof dh);
    tr_hash(s, th);
    derive(t->md, s->secret, "c hs traffic", th, s->c_hs);
    derive(t->md, s->secret, "s hs traffic", th, s->s_hs);
    step(t->md, s->secret, NULL, 0);
    t->state = S_EE;
    t->level = TLSC_HANDSHAKE;
    if (t->ops->secret(t->user, TLSC_HANDSHAKE, 0, s->s_hs, h) || t->ops->secret(t->user, TLSC_HANDSHAKE, 1, s->c_hs, h))
        BAD(A_INTERNAL, "ключи рукопожатия не поставились");
    return 0;
}

static int alpn_ours(const char *list, const struct rd *x) {
    const char *one;
    for (size_t n; (n = alpn_next(&list, &one)) != 0;) if (n == x->n && !memcmp(one, x->p, n)) return 1;
    return 0;
}

static int encrypted_extensions(struct tlsc *t, struct rd r) {
    struct rd xs, x, l;
    size_t id;
    unsigned seen = 0;
    if (sub(&r, 2, &xs) || r.n) BAD(A_DECODE, "EncryptedExtensions не разобрались");
    while (xs.n) {
        if (get(&xs, 2, &id) || sub(&xs, 2, &x)) BAD(A_DECODE, "EncryptedExtensions не разобрались");
        const unsigned bit = id == X_SNI && t->sni ? 1 : id == X_GROUPS ? 2 : id == X_ALPN && t->alpn ? 4 :
                             id == X_EARLY && t->early ? 8 : id == X_QUIC && t->quic ? 16 : 0;
        if (!bit) BAD(A_UNSUPPORTED, "сервер прислал расширение, которого не предлагали");
        if (seen & bit) BAD(A_ILLEGAL, "сервер повторил расширение");
        seen |= bit;
        if (bit == 4) {
            struct rd one;
            if (sub(&x, 2, &l) || x.n || sub(&l, 1, &one) || l.n || !one.n) BAD(A_DECODE, "ALPN сервера не разобрался");
            if (!alpn_ours(t->alpn, &one)) BAD(A_ILLEGAL, "сервер выбрал ALPN, которого не предлагали");
        } else if (bit == 16) {
            free(t->peer_tp);
            if (!(t->peer_tp = dup_n(x.p, x.n))) BAD(A_INTERNAL, "нет памяти");
            t->peer_tp_n = x.n;
        } else if (bit != 2 && x.n) BAD(A_DECODE, "EncryptedExtensions не разобрались");
    }
    if (t->alpn && !(seen & 4)) BAD(A_NO_ALPN, "сервер не согласовал ALPN");
    if (t->quic && !(seen & 16)) BAD(A_MISSING, "сервер без параметров транспорта QUIC");
    if (seen & 8) {
        /* Ключ 0-RTT выведен для набора билета: с другим набором сервер принять его не мог. */
        if (!t->resumed || t->suite != t->tk->suite) BAD(A_ILLEGAL, "сервер принял 0-RTT, которого не могло быть");
        t->early_ok = 1;
    }
    t->state = t->resumed ? S_FIN : S_CERT_CR;
    if (t->resumed) { memcpy(t->leaf, t->tk->leaf, 32); t->have_leaf = 1; }
    tk_free(t->tk);
    t->tk = NULL;
    return 0;
}

static int cert_request(struct tlsc *t, struct rd r) {
    struct rd ctx, xs, x, l;
    size_t id, alg;
    int have = 0;
    if (sub(&r, 1, &ctx) || sub(&r, 2, &xs) || r.n) BAD(A_DECODE, "CertificateRequest не разобрался");
    if (ctx.n) BAD(A_ILLEGAL, "CertificateRequest с контекстом");
    while (xs.n) {
        if (get(&xs, 2, &id) || sub(&xs, 2, &x)) BAD(A_DECODE, "CertificateRequest не разобрался");
        if (id != X_SIGALG) continue;
        if (have++) BAD(A_ILLEGAL, "CertificateRequest с повтором расширения");
        if (sub(&x, 2, &l) || x.n || !l.n || l.n & 1) BAD(A_DECODE, "CertificateRequest не разобрался");
        while (!get(&l, 2, &alg)) t->hs->cr_p256 |= alg == 0x0403;
    }
    if (!have) BAD(A_MISSING, "CertificateRequest без алгоритмов подписи");
    t->hs->ask_cert = 1;
    t->state = S_CERT;
    return 0;
}

static int certificate(struct tlsc *t, struct rd r) {
    struct rd ctx, list, der, x;
    const struct rd whole = r;
    if (sub(&r, 1, &ctx) || ctx.n || sub(&r, 3, &list) || r.n) BAD(A_DECODE, "Certificate не разобрался");
    if (!list.n) BAD(A_DECODE, "сервер не прислал сертификата");
    for (int i = 0; list.n; i++) {
        if (sub(&list, 3, &der) || !der.n || sub(&list, 2, &x)) BAD(A_DECODE, "Certificate не разобрался");
        if (i) continue;
        if (!(t->peer = dup_n(der.p, der.n))) BAD(A_INTERNAL, "нет памяти");
        t->peer_n = der.n;
        cr_hash(CR_SHA256, der.p, der.n, t->leaf);
        t->have_leaf = 1;
    }
    if (!(t->hs->chain = dup_n(whole.p, whole.n))) BAD(A_INTERNAL, "нет памяти");
    t->hs->chain_n = whole.n;
    t->state = S_CV;
    return 0;
}

/* Что подписывают в CertificateVerify (RFC 8446, 4.4.3). */
static size_t cv_text(int server, const unsigned char *th, size_t h, unsigned char out[64 + 34 + HMAX]) {
    memset(out, ' ', 64);
    memcpy(out + 64, server ? "TLS 1.3, server CertificateVerify" : "TLS 1.3, client CertificateVerify", 34);
    memcpy(out + 98, th, h);
    return 98 + h;
}

static int cert_verify(struct tlsc *t, struct rd r) {
    struct hs *s = t->hs;
    struct rd sig;
    size_t alg;
    unsigned char th[HMAX], text[64 + 34 + HMAX], dg[CR_HASH_MAX];
    struct cr_key k;
    int md, ok = 0;
    if (get(&r, 2, &alg) || sub(&r, 2, &sig) || r.n) BAD(A_DECODE, "CertificateVerify не разобрался");
    if (cr_x509_key(&k, t->peer, t->peer_n)) BAD(A_BADCERT, "сертификат сервера не разобрался");
    tr_hash(s, th);
    const size_t n = cv_text(1, th, cr_hash_len(t->md), text);
    switch (alg) {
        case 0x0403: case 0x0804: md = CR_SHA256; break;
        case 0x0503: case 0x0805: md = CR_SHA384; break;
        case 0x0806: md = CR_SHA512; break;
        case 0x0807: md = 0; break;
        default: BAD(A_ILLEGAL, "сервер подписал алгоритмом, которого не предлагали");
    }
    if (!md) ok = k.type == CR_KEY_ED25519 && sig.n == 64 && !cr_ed25519_verify(k.a.p, text, n, sig.p);
    else {
        const int ec = (alg & 0xff) == 3;                           /* кривая в TLS 1.3 задана алгоритмом */
        cr_hash(md, text, n, dg);
        ok = (!ec || k.curve == (alg == 0x0403 ? CR_P256 : CR_P384)) &&
             !cr_key_verify(&k, ec ? CR_SIG_ECDSA : CR_SIG_PSS, md, dg, sig.p, sig.n);
    }
    if (!ok) BAD(A_DECRYPT, "подпись сервера неверна");
    if (t->roots) {
        const unsigned char *der[CHAIN_MAX];
        size_t der_n[CHAIN_MAX], count = 0;
        struct rd c = { s->chain, s->chain_n }, list, one, x;
        if (sub(&c, 1, &x) || sub(&c, 3, &list)) BAD(A_INTERNAL, "Certificate не разобрался");
        while (count < CHAIN_MAX && !sub(&list, 3, &one) && !sub(&list, 2, &x)) { der[count] = one.p; der_n[count++] = one.n; }
        switch (cr_x509_verify(t->roots, der, der_n, count, t->host, time(NULL))) {
            case CR_X509_OK: break;
            case CR_X509_EPARSE: BAD(A_BADCERT, "сертификат сервера не разобрался");
            case CR_X509_ENOMEM: BAD(A_INTERNAL, "нет памяти");
            default: BAD(A_UNKNOWN_CA, "сертификат сервера не сошёлся с корнями, просрочен или выдан не на это имя");
        }
    }
    free(s->chain);
    s->chain = NULL;
    t->state = S_FIN;
    return 0;
}

/* ---- окончание рукопожатия ----------------------------------------------------------------------- */

static int say(struct tlsc *t, enum tlsc_level level, unsigned char *m, size_t n) {
    cr_hash_update(&t->hs->tr, m, n);
    return t->ops->send(t->user, level, m, n);
}

/* Certificate и, если есть чем подписать, CertificateVerify клиента. */
static int client_auth(struct tlsc *t) {
    const int have = t->cert && t->hs->cr_p256;
    const size_t cap = 160 + (have ? t->cert_n : 0);
    struct out o = { malloc(cap), 0, cap };
    unsigned char th[HMAX], text[64 + 34 + HMAX], dg[32], sr[32], ss[32], der[80];
    if (!o.p) return -1;
    num(&o, M_CERT, 1);
    size_t at = open_n(&o, 3);
    num(&o, 0, 1);
    size_t in = open_n(&o, 3);
    if (have) {
        num(&o, t->cert_n, 3);
        put(&o, t->cert, t->cert_n);
        num(&o, 0, 2);
    }
    shut(&o, in, 3);
    shut(&o, at, 3);
    int rc = o.n > o.cap ? -1 : say(t, TLSC_HANDSHAKE, o.p, o.n);
    if (have && !rc) {
        tr_hash(t->hs, th);
        cr_hash(CR_SHA256, text, cv_text(0, th, cr_hash_len(t->md), text), dg);
        rc = cr_p256_sign(t->key, dg, sr, ss);
        if (!rc) {
            const size_t n = cr_ecdsa_der(sr, ss, 32, der);
            o.n = 0;
            num(&o, M_CV, 1);
            at = open_n(&o, 3);
            num(&o, 0x0403, 2);
            num(&o, n, 2);
            put(&o, der, n);
            shut(&o, at, 3);
            rc = o.n > o.cap ? -1 : say(t, TLSC_HANDSHAKE, o.p, o.n);
        }
    }
    free(o.p);
    return rc;
}

static int server_finished(struct tlsc *t, const unsigned char *msg, size_t n) {
    struct hs *s = t->hs;
    const size_t h = cr_hash_len(t->md);
    unsigned char th[HMAX], v[HMAX], m[4 + HMAX] = { M_FIN, 0, 0, (unsigned char)h };
    if (n != 4 + h) BAD(A_DECODE, "Finished не той длины");
    tr_hash(s, th);
    finished(t->md, s->s_hs, th, v);
    if (cr_verdict(cr_diff(v, msg + 4, h))) BAD(A_DECRYPT, "Finished сервера не сошёлся");
    cr_hash_update(&s->tr, msg, n);
    tr_hash(s, th);
    derive(t->md, s->secret, "c ap traffic", th, t->c_ap);
    derive(t->md, s->secret, "s ap traffic", th, t->s_ap);
    if (s->ask_cert && client_auth(t)) BAD(A_INTERNAL, "сертификат клиента не отправлен");
    tr_hash(s, th);
    finished(t->md, s->c_hs, th, m + 4);
    if (say(t, TLSC_HANDSHAKE, m, 4 + h)) BAD(A_INTERNAL, "Finished не отправлен");
    if (t->tickets) {
        tr_hash(s, th);
        derive(t->md, s->secret, "res master", th, t->res);
    }
    if (t->ops->secret(t->user, TLSC_APP, 1, t->c_ap, h) || t->ops->secret(t->user, TLSC_APP, 0, t->s_ap, h))
        BAD(A_INTERNAL, "ключи соединения не поставились");
    if (t->quic) {                                                  /* ключи 1-RTT дальше сменяет сам ngtcp2 */
        cr_wipe(t->c_ap, sizeof t->c_ap);
        cr_wipe(t->s_ap, sizeof t->s_ap);
    }
    hs_free(t);
    t->level = TLSC_APP;
    t->state = S_DONE;
    return 0;
}

/* ---- после рукопожатия --------------------------------------------------------------------------- */

static int new_ticket(struct tlsc *t, struct rd r) {
    struct rd nonce, id, xs, x;
    size_t life, add, xid, early = 0;
    if (get(&r, 4, &life) || get(&r, 4, &add) || sub(&r, 1, &nonce) || sub(&r, 2, &id) || !id.n || sub(&r, 2, &xs) || r.n)
        BAD(A_DECODE, "билет не разобрался");
    while (xs.n) {
        if (get(&xs, 2, &xid) || sub(&xs, 2, &x)) BAD(A_DECODE, "билет не разобрался");
        if (xid == X_EARLY && (get(&x, 4, &early) || x.n)) BAD(A_DECODE, "билет не разобрался");
    }
    if (t->quic && early && early != 0xffffffffu) BAD(A_ILLEGAL, "билет QUIC с пределом 0-RTT");      /* RFC 9001, 4.6.1 */
    if (!t->tickets || !life || id.n > TICKET_MAX) return 0;
    struct ticket *k = calloc(1, sizeof *k + id.n);
    if (!k) return 0;                                               /* билет — ускорение, а не условие */
    const size_t h = cr_hash_len(t->md);
    unsigned char info[2 + 1 + 6 + 10 + 1 + 255];                   /* nonce бывает длиннее контекста в label */
    struct out o = { info, 0, sizeof info };
    num(&o, h, 2);
    num(&o, 16, 1);
    put(&o, "tls13 resumption", 16);
    num(&o, nonce.n, 1);
    put(&o, nonce.p, nonce.n);
    k->life = life > TICKET_LIFE ? TICKET_LIFE : (uint32_t)life;
    k->age_add = (uint32_t)add;
    k->at = now_ms();
    k->suite = t->suite;
    k->id_n = (uint16_t)id.n;
    k->early = early != 0;
    memcpy(k->bind, t->bind, 32);
    memcpy(k->leaf, t->leaf, 32);
    memcpy(k->id, id.p, id.n);
    if (o.n <= o.cap && !cr_hkdf_expand(t->md, t->res, h, info, o.n, k->psk, h) && t->ops->ticket)
        t->ops->ticket(t->user, (unsigned char *)k, sizeof *k + id.n);
    tk_free(k);
    return 0;
}

static int next_secret(struct tlsc *t, unsigned char *sec, int tx) {
    unsigned char n[HMAX];
    const size_t h = cr_hash_len(t->md);
    label(t->md, sec, h, "traffic upd", NULL, 0, n, h);
    memcpy(sec, n, h);
    cr_wipe(n, sizeof n);
    if (t->ops->secret(t->user, TLSC_APP, tx, sec, h)) BAD(A_INTERNAL, "новый ключ не поставился");
    return 0;
}
int tlsc_rekey(struct tlsc *t) {
    static const unsigned char m[5] = { M_KEYUP, 0, 0, 1, 0 };
    if (t->state != S_DONE || t->quic) return -1;
    if (t->ops->send(t->user, TLSC_APP, m, sizeof m)) BAD(A_INTERNAL, "KeyUpdate не отправлен");
    return next_secret(t, t->c_ap, 1);
}
static int key_update(struct tlsc *t, struct rd r) {
    if (t->quic) BAD(A_UNEXPECTED, "KeyUpdate внутри QUIC");        /* RFC 9001, 6 */
    if (r.n != 1) BAD(A_DECODE, "KeyUpdate не разобрался");
    if (r.p[0] > 1) BAD(A_ILLEGAL, "KeyUpdate с неизвестной просьбой");
    if (next_secret(t, t->s_ap, 0)) return -1;
    return r.p[0] ? tlsc_rekey(t) : 0;
}

/* ---- приём --------------------------------------------------------------------------------------- */

static int message(struct tlsc *t, const unsigned char *m, size_t n) {
    const struct rd body = { m + 4, n - 4 };
    const unsigned type = m[0];
    int rc;
    switch (t->state) {
        case S_SH:
            if (type != M_SH) break;
            return server_hello(t, m, n);
        case S_EE:
            if (type != M_EE) break;
            rc = encrypted_extensions(t, body);
            goto fold;
        case S_CERT_CR:
            if (type == M_CR) { rc = cert_request(t, body); goto fold; }
            __attribute__((fallthrough));
        case S_CERT:
            if (type != M_CERT) break;
            rc = certificate(t, body);
            goto fold;
        case S_CV:
            if (type != M_CV) break;
            rc = cert_verify(t, body);
            goto fold;
        case S_FIN:
            if (type != M_FIN) break;
            return server_finished(t, m, n);
        case S_DONE:
            if (type == M_TICKET) return new_ticket(t, body);
            if (type == M_KEYUP) return key_update(t, body);
            break;
    }
    BAD(A_UNEXPECTED, "сообщение рукопожатия не в свой черёд");
fold:
    if (!rc) cr_hash_update(&t->hs->tr, m, n);
    return rc;
}

int tlsc_input(struct tlsc *t, enum tlsc_level level, const unsigned char *d, size_t n) {
    if (t->state == S_DEAD) return -1;
    if (!n) return 0;
    if (t->state == S_NEW || level != t->level) BAD(A_UNEXPECTED, "сообщение рукопожатия не на своём уровне");
    if (t->in_n + n > t->in_cap) {
        /* Одно сообщение и начало следующего: длина сверяется ниже раньше, чем его тело соберётся. */
        size_t cap = t->in_n + n;
        if (cap > 2 * MSG_MAX) BAD(A_ILLEGAL, "сообщение рукопожатия слишком длинное");
        if (cap < 2 * t->in_cap) cap = 2 * t->in_cap;
        unsigned char *p = realloc(t->in, cap);
        if (!p) BAD(A_INTERNAL, "нет памяти");
        t->in = p;
        t->in_cap = cap;
    }
    memcpy(t->in + t->in_n, d, n);
    t->in_n += n;
    size_t at = 0;
    while (t->in_n - at >= 4) {
        const unsigned char *m = t->in + at, was = t->level;
        const size_t len = 4 + ((size_t)m[1] << 16 | (size_t)m[2] << 8 | m[3]);
        const int rekey = m[0] == M_KEYUP;
        if (len > MSG_MAX) BAD(A_ILLEGAL, "сообщение рукопожатия слишком длинное");
        if (len > t->in_n - at) break;
        if (message(t, m, len)) return -1;
        at += len;
        if ((t->level != was || rekey) && at != t->in_n) BAD(A_UNEXPECTED, "сообщение рукопожатия поперёк смены ключа");
    }
    if (at) memmove(t->in, t->in + at, t->in_n - at);
    t->in_n -= at;
    if (!t->in_n && t->state == S_DONE) { free(t->in); t->in = NULL; t->in_cap = 0; }
    return 0;
}

/* ---- сведения ------------------------------------------------------------------------------------ */

int tlsc_started(const struct tlsc *t) { return t->state != S_NEW; }
int tlsc_done(const struct tlsc *t) { return t->state == S_DONE; }
unsigned char tlsc_alert(const struct tlsc *t) { return t->alert; }
const char *tlsc_why(const struct tlsc *t) { return t->why; }
unsigned tlsc_suite(const struct tlsc *t) { return t->suite; }
int tlsc_early_accepted(const struct tlsc *t) { return t->early_ok; }
int tlsc_resumed(const struct tlsc *t) { return t->resumed; }
const unsigned char *tlsc_peer_transport(const struct tlsc *t, size_t *n) { *n = t->peer_tp_n; return t->peer_tp; }
const unsigned char *tlsc_peer_cert(const struct tlsc *t, size_t *n) { *n = t->peer_n; return t->peer; }
int tlsc_peer_sha256(const struct tlsc *t, unsigned char out[32]) {
    if (!t->have_leaf) return -1;
    memcpy(out, t->leaf, 32);
    return 0;
}
