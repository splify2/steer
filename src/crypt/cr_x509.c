/* Разбор сертификата, хранилище корней и построение пути (RFC 5280, имена — RFC 6125).
 *
 * ПРАВИЛО ФАЙЛА: непонятное — отказ, а не догадка.
 *   DER       длины определённые и кратчайшие, теги ожидаемые, лишних байт внутри и после структуры нет,
 *             повторённое расширение — отказ, алгоритм подписи внутри и снаружи совпадает побайтово;
 *   цепочка   издатель находится по имени (байты DER), подпись проверяется его ключом; у издателя обязаны быть
 *             basicConstraints CA, keyCertSign (если есть keyUsage), pathLen не превышен, serverAuth не
 *             исключён (если есть EKU), сроки каждого звена — на момент now; критическое расширение, которого
 *             нет в списке обработанных, — отказ;
 *   имена     SAN: DNS (звёздочка — целая первая метка и не меньше двух меток за ней) или IP. CN читается, только
 *             если расширения SAN нет вовсе (так выпускают свои корпоративные центры), и адресом быть не может;
 *   ограничения имён  DNS и IP сверяются, каталог (directoryName) — приставкой имени; чего сверить не умеем
 *             (почта и URI при таком же имени в сертификате, исключённый каталог, minimum/maximum), — отказ.
 * Подписи — SHA-256/384/512 с RSA PKCS#1, RSA-PSS, ECDSA P-256/P-384 и Ed25519. SHA-1 и MD5 не принимаются.
 * Отзыв не проверяется (довод — в src/proto/tls/certverify.c).
 *
 * Все входы открытые: постоянное время здесь ни к чему. */
#include "cr_x509.h"
#include <stdlib.h>
#include <arpa/inet.h>

/* ---- DER -------------------------------------------------------------------------------------- */

#define T_BOOL 0x01
#define T_INT  0x02
#define T_BITS 0x03
#define T_OCT  0x04
#define T_NULL 0x05
#define T_OID  0x06
#define T_UTF8 0x0c
#define T_PRINT 0x13
#define T_IA5  0x16
#define T_UTC  0x17
#define T_GEN  0x18
#define T_SEQ  0x30
#define T_SET  0x31
#define T_CTX(n)  (0x80 | (n))
#define T_CTXC(n) (0xa0 | (n))

/* Следующий элемент r: тег и содержимое; r продвигается. -1 — не DER или не хватило байт. */
static int next(struct cr_span *r, unsigned *tag, struct cr_span *v) {
    const unsigned char *p = r->p;
    if (r->n < 2 || (p[0] & 31) == 31) return -1;           /* длинные теги в X.509 не встречаются */
    size_t len = p[1], h = 2;
    if (len & 128) {
        const size_t k = len & 127;
        if (!k || k > 3 || r->n < 2 + k) return -1;
        len = 0;
        for (size_t i = 0; i < k; i++) len = len << 8 | p[2 + i];
        if (len < 128 || (k > 1 && len >> (8 * (k - 1)) == 0)) return -1;
        h += k;
    }
    if (len > r->n - h) return -1;
    *tag = p[0];
    v->p = p + h;
    v->n = len;
    r->p += h + len;
    r->n -= h + len;
    return 0;
}
static int want(struct cr_span *r, unsigned tag, struct cr_span *v) {
    unsigned t;
    return next(r, &t, v) || t != tag ? -1 : 0;
}
static int peek(const struct cr_span *r, unsigned tag) { return r->n && r->p[0] == tag; }
static int same(const struct cr_span *a, const struct cr_span *b) { return a->n == b->n && !memcmp(a->p, b->p, a->n); }
#define IS(s, lit) ((s).n == sizeof(lit) - 1 && !memcmp((s).p, lit, sizeof(lit) - 1))

/* Неотрицательное целое: содержимое без ведущего нуля. */
static int uint_of(struct cr_span *r, struct cr_span *v) {
    if (want(r, T_INT, v) || !v->n || (v->p[0] & 128)) return -1;
    if (!v->p[0] && v->n > 1) {
        if (!(v->p[1] & 128)) return -1;
        v->p++; v->n--;
    }
    return 0;
}

/* ---- алгоритмы и ключи -------------------------------------------------------------------------- */

#define OID_RSA      "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
#define OID_PSS      "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a"
#define OID_MGF1     "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08"
#define OID_PKCS1    "\x2a\x86\x48\x86\xf7\x0d\x01\x01"             /* + 11, 12, 13: sha256, sha384, sha512 */
#define OID_EC       "\x2a\x86\x48\xce\x3d\x02\x01"
#define OID_P256     "\x2a\x86\x48\xce\x3d\x03\x01\x07"
#define OID_P384     "\x2b\x81\x04\x00\x22"
#define OID_ECDSA    "\x2a\x86\x48\xce\x3d\x04\x03"                 /* + 2, 3, 4 */
#define OID_ED25519  "\x2b\x65\x70"
#define OID_SHA2     "\x60\x86\x48\x01\x65\x03\x04\x02"             /* + 1, 2, 3 */

/* AlgorithmIdentifier хеша -> enum cr_alg; параметры — NULL или ничего. */
static int hash_alg(struct cr_span *r) {
    struct cr_span a, o, x;
    if (want(r, T_SEQ, &a) || want(&a, T_OID, &o)) return -1;
    if (a.n && (want(&a, T_NULL, &x) || x.n || a.n)) return -1;
    if (o.n != sizeof OID_SHA2 || memcmp(o.p, OID_SHA2, o.n - 1)) return -1;
    return o.p[o.n - 1] >= 1 && o.p[o.n - 1] <= 3 ? o.p[o.n - 1] : -1;      /* порядок OID тот же, что у enum cr_alg */
}
/* Параметры PSS: хеш и MGF1 обязаны совпадать, соль — любая (её длину покажет сама подпись), trailer — умолчание. */
static int pss_params(struct cr_span a) {
    struct cr_span s, h, m, o, x;
    if (want(&a, T_SEQ, &s) || a.n) return -1;
    if (want(&s, T_CTXC(0), &h) || want(&s, T_CTXC(1), &m)) return -1;      /* умолчание — SHA-1, его не берём */
    if (peek(&s, T_CTXC(2)) && (want(&s, T_CTXC(2), &x) || uint_of(&x, &o) || x.n)) return -1;
    if (s.n) return -1;
    const int alg = hash_alg(&h);
    if (alg < 0 || h.n || want(&m, T_SEQ, &x) || m.n || want(&x, T_OID, &o) || !IS(o, OID_MGF1)) return -1;
    return hash_alg(&x) == alg && !x.n ? alg : -1;
}
/* Алгоритм подписи сертификата. Незнакомый — не ошибка разбора: у корня его подпись никто не проверяет. */
static int sig_alg(struct cr_cert *c, struct cr_span a) {
    struct cr_span o, x;
    if (want(&a, T_OID, &o)) return -1;
    if (o.n == sizeof OID_PKCS1 && !memcmp(o.p, OID_PKCS1, o.n - 1) && o.p[o.n - 1] >= 11 && o.p[o.n - 1] <= 13) {
        if (a.n && (want(&a, T_NULL, &x) || x.n || a.n)) return -1;
        c->sig_type = CR_SIG_PKCS1;
        c->sig_hash = (uint8_t)(o.p[o.n - 1] - 10);
    } else if (o.n == sizeof OID_ECDSA && !memcmp(o.p, OID_ECDSA, o.n - 1) && o.p[o.n - 1] >= 2 && o.p[o.n - 1] <= 4) {
        if (a.n) return -1;
        c->sig_type = CR_SIG_ECDSA;
        c->sig_hash = (uint8_t)(o.p[o.n - 1] - 1);
    } else if (IS(o, OID_ED25519)) {
        if (a.n) return -1;
        c->sig_type = CR_SIG_ED25519;
    } else if (IS(o, OID_PSS)) {
        const int h = pss_params(a);
        if (h > 0) { c->sig_type = CR_SIG_PSS; c->sig_hash = (uint8_t)h; }
    }
    return 0;
}
/* SubjectPublicKeyInfo. Незнакомый ключ — CR_KEY_NONE без отказа. */
static int spki(struct cr_key *k, struct cr_span s) {
    struct cr_span a, o, b, x;
    memset(k, 0, sizeof *k);
    if (want(&s, T_SEQ, &a) || want(&s, T_BITS, &b) || s.n || want(&a, T_OID, &o)) return -1;
    if (b.n < 2 || b.p[0]) return -1;                       /* ключ — целое число байт */
    b.p++; b.n--;
    if (IS(o, OID_RSA)) {
        if (want(&a, T_NULL, &x) || x.n || a.n || want(&b, T_SEQ, &x) || b.n) return -1;
        if (uint_of(&x, &k->a) || uint_of(&x, &k->e) || x.n) return -1;
        if (k->a.n <= CR_RSA_MAX) k->type = CR_KEY_RSA;
    } else if (IS(o, OID_EC)) {
        if (want(&a, T_OID, &x) || a.n) return -1;
        k->curve = IS(x, OID_P256) ? CR_P256 : IS(x, OID_P384) ? CR_P384 : 0;
        if (!k->curve || b.n != 1 + 2 * cr_ec_size(k->curve)) return 0;
        k->a = b;
        k->type = CR_KEY_EC;
    } else if (IS(o, OID_ED25519)) {
        if (a.n || b.n != 32) return -1;
        k->a = b;
        k->type = CR_KEY_ED25519;
    }
    return 0;
}

int cr_key_verify(const struct cr_key *k, int sig_type, int hash, const unsigned char *digest,
                  const unsigned char *sig, size_t sig_n) {
    if (k->type == CR_KEY_RSA && (sig_type == CR_SIG_PKCS1 || sig_type == CR_SIG_PSS))
        return (sig_type == CR_SIG_PSS ? cr_rsa_verify_pss : cr_rsa_verify_pkcs1)(k->a.p, k->a.n, k->e.p, k->e.n, hash, digest, sig, sig_n);
    if (k->type == CR_KEY_EC && sig_type == CR_SIG_ECDSA)
        return cr_ecdsa_verify(k->curve, k->a.p, k->a.n, digest, cr_hash_len(hash), sig, sig_n);
    return -1;
}
static int cert_signed_by(const struct cr_cert *c, const struct cr_key *k) {
    unsigned char h[CR_HASH_MAX];
    if (c->sig_type == CR_SIG_NONE) return 0;
    if (c->sig_type == CR_SIG_ED25519)
        return k->type == CR_KEY_ED25519 && c->sig.n == 64 && !cr_ed25519_verify(k->a.p, c->tbs.p, c->tbs.n, c->sig.p);
    cr_hash(c->sig_hash, c->tbs.p, c->tbs.n, h);
    return !cr_key_verify(k, c->sig_type, c->sig_hash, h, c->sig.p, c->sig.n);
}

/* ---- время -------------------------------------------------------------------------------------- */

static int two(const unsigned char *p) {
    return p[0] >= '0' && p[0] <= '9' && p[1] >= '0' && p[1] <= '9' ? (p[0] - '0') * 10 + p[1] - '0' : -1;
}
static int time_of(struct cr_span *r, int64_t *out) {
    static const unsigned char mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    struct cr_span v;
    unsigned tag;
    int f[7];                                               /* век, год, месяц, день, час, минута, секунда */
    if (next(r, &tag, &v) || (tag != T_UTC && tag != T_GEN)) return -1;
    if (v.n != (tag == T_UTC ? 13u : 15u) || v.p[v.n - 1] != 'Z') return -1;
    const int g = tag == T_GEN;
    for (int i = !g; i < 7; i++) if ((f[i] = two(v.p + 2 * (i - !g))) < 0) return -1;
    if (!g) f[0] = f[1] >= 50 ? 19 : 20;
    const int y = f[0] * 100 + f[1], leap = (y % 4 == 0 && y % 100) || y % 400 == 0;
    if (f[2] < 1 || f[2] > 12 || f[3] < 1 || f[3] > mdays[f[2] - 1] + (f[2] == 2 && leap) || f[4] > 23 || f[5] > 59 || f[6] > 59) return -1;
    /* Дни от 0000-03-01: год начинается с марта, и високосный день всегда последний. */
    const int64_t yy = y - (f[2] <= 2), mp = (f[2] + 9) % 12;
    const int64_t days = yy * 365 + yy / 4 - yy / 100 + yy / 400 + (153 * mp + 2) / 5 + f[3] - 1 - 719468;
    *out = days * 86400 + f[4] * 3600 + f[5] * 60 + f[6];
    return 0;
}

/* ---- сертификат --------------------------------------------------------------------------------- */

#define EXT_SKID 14
#define EXT_KU 15
#define EXT_SAN 17
#define EXT_BC 19
#define EXT_NC 30
#define EXT_CRLDP 31
#define EXT_POLICIES 32
#define EXT_AKID 35
#define EXT_EKU 37

static int extension(struct cr_cert *c, uint64_t *seen, struct cr_span *exts) {
    struct cr_span e, o, v, x;
    int critical = 0;
    if (want(exts, T_SEQ, &e) || want(&e, T_OID, &o)) return -1;
    if (peek(&e, T_BOOL)) {
        if (want(&e, T_BOOL, &x) || x.n != 1) return -1;
        critical = x.p[0] != 0;                             /* явное FALSE в живых сертификатах встречается */
    }
    if (want(&e, T_OCT, &v) || e.n) return -1;
    const unsigned id = o.n == 3 && o.p[0] == 0x55 && o.p[1] == 0x1d && o.p[2] < 64 ? o.p[2] : 0;
    if (!id) { c->bad_critical |= (uint8_t)critical; return 0; }
    if (*seen >> id & 1) return -1;
    *seen |= 1ull << id;
    switch (id) {
        case EXT_KU:
            if (want(&v, T_BITS, &x) || v.n || x.n < 2 || x.n > 3 || x.p[0] > 7) return -1;
            c->has_ku = 1;
            for (unsigned i = 0; i < 8 * (x.n - 1); i++) if (x.p[1 + i / 8] >> (7 - i % 8) & 1) c->ku |= (uint16_t)(1u << i);
            return 0;
        case EXT_BC:
            if (want(&v, T_SEQ, &e) || v.n) return -1;
            if (peek(&e, T_BOOL)) { if (want(&e, T_BOOL, &x) || x.n != 1) return -1; c->ca = x.p[0] != 0; }
            if (e.n) {                                      /* pathLen без CA ничего не значит: у листьев встречается */
                if (uint_of(&e, &x) || e.n) return -1;
                c->pathlen = x.n > 1 ? 255 : x.p[0];
            }
            return 0;
        case EXT_EKU:
            if (want(&v, T_SEQ, &e) || v.n || !e.n) return -1;
            c->has_eku = 1;
            while (e.n) {
                if (want(&e, T_OID, &x)) return -1;
                if (IS(x, "\x2b\x06\x01\x05\x05\x07\x03\x01") || IS(x, "\x55\x1d\x25\x00")) c->eku_server = 1;
            }
            return 0;
        case EXT_SAN:
            if (want(&v, T_SEQ, &c->san) || v.n) return -1;
            return 0;
        case EXT_NC:
            if (want(&v, T_SEQ, &c->nc) || v.n || !c->nc.n) return -1;
            return 0;
        /* Политики: их требований никто не выдвигал, поэтому и критические они выполнены. */
        case EXT_SKID: case EXT_AKID: case EXT_CRLDP: case EXT_POLICIES: return 0;
    }
    c->bad_critical |= (uint8_t)critical;
    return 0;
}

/* Общая голова разбора: до ключа включительно; t остаётся на том, что за ключом. */
static int head(struct cr_cert *c, const unsigned char *der, size_t n, struct cr_span *t, struct cr_span *outer) {
    struct cr_span all = { der, n }, v, alg;
    memset(c, 0, sizeof *c);
    c->pathlen = -1;
    if (!der || want(&all, T_SEQ, outer) || all.n) return -1;
    c->tbs.p = outer->p;
    if (want(outer, T_SEQ, t)) return -1;
    c->tbs.n = (size_t)(outer->p - c->tbs.p);
    if (peek(t, T_CTXC(0))) {
        if (want(t, T_CTXC(0), &v) || want(&v, T_INT, &alg) || v.n || alg.n != 1 || alg.p[0] > 2) return -1;
        c->ku = alg.p[0];                                   /* на время разбора — номер версии */
    }
    if (want(t, T_INT, &v) || !v.n) return -1;              /* серийный номер: любой */
    if (want(t, T_SEQ, &alg)) return -1;
    c->sig = alg;
    struct cr_span nm = *t;
    if (want(t, T_SEQ, &c->issuer)) return -1;
    c->issuer.p = nm.p; c->issuer.n = (size_t)(t->p - nm.p);
    if (want(t, T_SEQ, &v) || time_of(&v, &c->from) || time_of(&v, &c->to) || v.n) return -1;
    nm = *t;
    if (want(t, T_SEQ, &c->subject)) return -1;
    c->subject.p = nm.p; c->subject.n = (size_t)(t->p - nm.p);
    return want(t, T_SEQ, &v) || spki(&c->key, v) ? -1 : 0;
}

int cr_x509_key(struct cr_key *k, const unsigned char *der, size_t n) {
    struct cr_cert c;
    struct cr_span t, outer;
    if (head(&c, der, n, &t, &outer) || c.key.type == CR_KEY_NONE) return -1;
    *k = c.key;
    return 0;
}

int cr_x509_parse(struct cr_cert *c, const unsigned char *der, size_t n) {
    struct cr_span t, outer, v, x;
    if (head(c, der, n, &t, &outer)) return -1;
    const int version = c->ku;
    const struct cr_span inner = c->sig;
    c->ku = 0;
    for (unsigned id = 1; id <= 2; id++)                    /* issuerUniqueID, subjectUniqueID */
        if (peek(&t, T_CTX(id)) && (want(&t, T_CTX(id), &v) || version < 1)) return -1;
    if (peek(&t, T_CTXC(3))) {
        uint64_t seen = 0;
        if (version != 2 || want(&t, T_CTXC(3), &v) || want(&v, T_SEQ, &x) || v.n || !x.n) return -1;
        while (x.n) if (extension(c, &seen, &x)) return -1;
    }
    if (t.n) return -1;
    if (want(&outer, T_SEQ, &v) || !same(&v, &inner) || sig_alg(c, v)) return -1;
    if (want(&outer, T_BITS, &c->sig) || outer.n || c->sig.n < 2 || c->sig.p[0]) return -1;
    c->sig.p++; c->sig.n--;
    return 0;
}

/* ---- имена -------------------------------------------------------------------------------------- */

#define GN_MAIL 1
#define GN_DNS 2
#define GN_DIR 4
#define GN_URI 6
#define GN_IP 7

static unsigned char low(unsigned char c) { return c >= 'A' && c <= 'Z' ? (unsigned char)(c + 32) : c; }
static int ieq(const unsigned char *a, const unsigned char *b, size_t n) {
    for (size_t i = 0; i < n; i++) if (low(a[i]) != low(b[i])) return 0;
    return 1;
}
/* Имя из SAN против имени узла (без точки в конце). */
static int dns_match(struct cr_span pat, const unsigned char *h, size_t n) {
    if (pat.n > 2 && pat.p[0] == '*' && pat.p[1] == '.') {
        size_t dot = 0, more = 0;
        while (dot < n && h[dot] != '.') dot++;
        if (!dot || dot == n) return 0;
        pat.p++; pat.n--;                                   /* «.example.com» против хвоста узла за первой меткой */
        for (size_t i = 1; i < pat.n; i++) more |= pat.p[i] == '.';
        h += dot; n -= dot;
        if (!more) return 0;                                /* *.com не годится никому */
    }
    if (pat.n != n) return 0;
    for (size_t i = 0; i < n; i++) if (pat.p[i] == '*') return 0;
    return ieq(pat.p, h, n);
}
/* Имя узла среди CN листа. Прочтённое имя остаётся в c->cn: ограничения имён издателей касаются и его. */
static int cn_ok(struct cr_cert *c, const unsigned char *h, size_t n) {
    struct cr_span subj = c->subject, s, set, atv, oid, v;
    unsigned tag;
    if (want(&subj, T_SEQ, &s)) return 0;
    while (s.n) {
        if (want(&s, T_SET, &set)) return 0;
        while (set.n) {
            if (want(&set, T_SEQ, &atv) || want(&atv, T_OID, &oid) || next(&atv, &tag, &v) || atv.n) return 0;
            if (!IS(oid, "\x55\x04\x03") || (tag != T_UTF8 && tag != T_PRINT && tag != T_IA5)) continue;
            if (dns_match(v, h, n)) { c->cn = v; return 1; }
        }
    }
    return 0;
}
static int host_ok(struct cr_cert *c, const char *host) {
    unsigned char ip[16];
    size_t n = strlen(host), ip_n = 0;
    struct cr_span s = c->san, v;
    unsigned tag;
    if (inet_pton(AF_INET, host, ip) == 1) ip_n = 4;
    else if (inet_pton(AF_INET6, host, ip) == 1) ip_n = 16;
    if (n && host[n - 1] == '.') n--;
    if (!n) return 0;
    if (!s.p) return !ip_n && cn_ok(c, (const unsigned char *)host, n);
    while (s.n) {
        if (next(&s, &tag, &v)) return 0;
        if (ip_n ? tag == T_CTX(GN_IP) && v.n == ip_n && !memcmp(v.p, ip, ip_n)
                 : tag == T_CTX(GN_DNS) && dns_match(v, (const unsigned char *)host, n)) return 1;
    }
    return 0;
}

/* Имя name под основанием base: равно ему или лежит глубже. «.example.com» — только глубже; пустое — всё. */
static int dns_under(struct cr_span name, struct cr_span base) {
    if (!base.n) return 1;
    const int dot = base.p[0] == '.';
    if (name.n < base.n || !ieq(name.p + name.n - base.n, base.p, base.n)) return 0;
    return dot ? name.n > base.n : name.n == base.n || name.p[name.n - base.n - 1] == '.';
}
/* Одно имя gn (тег, значение) против одного основания того же вида. 1 — внутри, 0 — снаружи. excl — основание
 * исключающее: звёздочка в имени задевает и то, что лежит под ней (*.example.com против excluded a.example.com). */
static int name_in(unsigned kind, struct cr_span v, struct cr_span base, int excl) {
    if (kind == GN_DNS) {
        if (v.n > 2 && v.p[0] == '*' && v.p[1] == '.') {
            v.p += 2; v.n -= 2;
            if (excl && dns_under(base, v)) return 1;
        }
        return dns_under(v, base);
    }
    if (kind == GN_IP) {                                    /* основание — адрес и маска */
        if (base.n != 2 * v.n) return 0;
        for (size_t i = 0; i < v.n; i++) if ((v.p[i] ^ base.p[i]) & base.p[v.n + i]) return 0;
        return 1;
    }
    return 0;
}
/* Одно имя сертификата против разрешённых (part[0]) и исключённых (part[1]) оснований. */
static int name_ok(const struct cr_span part[2], unsigned kind, struct cr_span v) {
    int need = 0, in = 0;
    for (unsigned ex = 0; ex < 2; ex++)
        for (struct cr_span sub = part[ex], st, base; sub.n;) {
            unsigned bt;
            if (want(&sub, T_SEQ, &st) || next(&st, &bt, &base)) return 0;
            if ((bt & 31) != kind) continue;
            if (kind != GN_DNS && kind != GN_IP) return 0;
            if (kind == GN_IP && (v.n != 4 && v.n != 16)) return 0;
            if (ex) { if (name_in(kind, v, base, 1)) return 0; }
            else { need = 1; in |= name_in(kind, v, base, 0); }
        }
    return !need || in;
}
/* Ограничения имён издателя nc против сертификата c. 0 — выполнены. */
static int constraints_ok(struct cr_span nc, const struct cr_cert *c) {
    struct cr_span part[2] = { { 0, 0 }, { 0, 0 } }, v, sub, st, base;
    unsigned tag;
    for (unsigned i = 0; i < 2; i++) if (peek(&nc, T_CTXC(i)) && (want(&nc, T_CTXC(i), &part[i]) || !part[i].n)) return -1;
    if (nc.n) return -1;
    /* Каталог: subject листа начинается с разрешённых RDN. */
    int dir = 0, dir_ok = 0;
    for (sub = part[0]; sub.n;) {
        if (want(&sub, T_SEQ, &st) || next(&st, &tag, &base) || st.n) return -1;        /* minimum, maximum — отказ */
        if (tag != T_CTXC(GN_DIR)) continue;
        struct cr_span rdn, subj = c->subject, s;
        if (want(&base, T_SEQ, &rdn) || base.n || want(&subj, T_SEQ, &s)) return -1;
        dir = 1;
        dir_ok |= s.n >= rdn.n && !memcmp(s.p, rdn.p, rdn.n);
    }
    if (dir && !dir_ok) return -1;
    for (sub = part[1]; sub.n;) {
        if (want(&sub, T_SEQ, &st) || next(&st, &tag, &base) || st.n) return -1;
        if (tag == T_CTXC(GN_DIR)) return -1;               /* равенство имён каталога шире, чем равенство байт */
    }
    for (struct cr_span san = c->san; san.n;) {
        if (next(&san, &tag, &v)) return -1;
        if (!name_ok(part, tag & 31, v)) return -1;
    }
    if (c->cn.p && !name_ok(part, GN_DNS, c->cn)) return -1;
    return 0;
}

/* ---- хранилище корней ---------------------------------------------------------------------------- */

/* Корень — это имя, ключ, срок и ограничения. Сертификат целиком не хранится: из полутора тысяч байт нужны
 * триста, а корней полторы сотни. Имя — первыми 16 байтами SHA-256: совпадение хешей чужих имён привело бы лишь
 * к лишней проверке подписи чужим ключом. Записи лежат подряд в одном куске памяти. */
struct rrec {
    unsigned char name[16];
    int64_t from, to;
    int32_t pathlen;
    uint16_t a_n, nc_n;                                     /* за записью: ключ (a), показатель (e), ограничения (nc) */
    uint8_t type, curve, e_n, pad;
};
struct cr_roots { size_t n, count; unsigned char d[]; };
#define ALIGN8(x) (((x) + 7) & ~(size_t)7)

static void name_id(struct cr_span nm, unsigned char id[16]) {
    unsigned char h[32];
    cr_hash(CR_SHA256, nm.p, nm.n, h);
    memcpy(id, h, 16);
}
/* Размер записи корня c; при out != NULL — и сама запись. 0 — в корни не годится. */
static size_t root_put(unsigned char *out, const struct cr_cert *c) {
    struct rrec r;
    if (!c->ca || c->key.type == CR_KEY_NONE || c->bad_critical || (c->has_ku && !(c->ku & 32)) || c->key.e.n > 8 || c->nc.n > 4096) return 0;
    const size_t need = ALIGN8(sizeof r + c->key.a.n + c->key.e.n + c->nc.n);
    if (!out) return need;
    memset(&r, 0, sizeof r);
    name_id(c->subject, r.name);
    r.from = c->from; r.to = c->to; r.pathlen = c->pathlen;
    r.type = c->key.type; r.curve = c->key.curve;
    r.a_n = (uint16_t)c->key.a.n; r.e_n = (uint8_t)c->key.e.n; r.nc_n = (uint16_t)c->nc.n;
    memset(out + need - 8, 0, 8);
    memcpy(out, &r, sizeof r);
    out += sizeof r;
    memcpy(out, c->key.a.p, r.a_n);
    if (r.e_n) memcpy(out + r.a_n, c->key.e.p, r.e_n);
    if (r.nc_n) memcpy(out + r.a_n + r.e_n, c->nc.p, r.nc_n);
    return need;
}

/* Один блок base64 до «-». Возвращает длину DER или 0, если встретился чужой знак. */
static size_t unbase64(const unsigned char *p, const unsigned char *end, unsigned char *out, const unsigned char **stop) {
    static const signed char inv[128] = {
        ['+'] = 63, ['/'] = 64, ['0'] = 53, 54, 55, 56, 57, 58, 59, 60, 61, 62,
        ['A'] = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
        ['a'] = 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52 };
    uint32_t v = 0;
    unsigned have = 0, pad = 0, bad = 0;
    size_t n = 0;
    for (; p < end && *p != '-'; p++) {
        const unsigned char ch = *p;
        if (ch == '\n' || ch == '\r' || ch == ' ' || ch == '\t') continue;
        if (ch == '=') { pad++; continue; }
        const int d = ch < 128 ? inv[ch] : 0;
        if (!d || pad) { bad = 1; continue; }
        v = v << 6 | (unsigned)(d - 1);
        if (++have == 4) {
            out[n] = (unsigned char)(v >> 16); out[n + 1] = (unsigned char)(v >> 8); out[n + 2] = (unsigned char)v;
            n += 3; have = 0;
        }
    }
    *stop = p;
    if (bad || have == 1 || (have && pad != 4 - have) || (!have && pad)) return 0;
    if (have == 2) out[n++] = (unsigned char)(v >> 4);
    if (have == 3) { out[n++] = (unsigned char)(v >> 10); out[n++] = (unsigned char)(v >> 2); }
    return n;
}

static struct cr_roots *roots_grow(struct cr_roots *r, size_t *cap, size_t need) {
    if (r && r->n + need <= *cap) return r;
    const size_t c = (*cap ? *cap * 2 : 4096) + need;
    struct cr_roots *q = realloc(r, sizeof *q + c);
    if (!q) { free(r); return NULL; }
    if (!r) q->n = q->count = 0;
    *cap = c;
    return q;
}
struct cr_roots *cr_roots_pem(const unsigned char *pem, size_t n) {
    static const char mark[] = "-----BEGIN CERTIFICATE-----";
    const size_t ml = sizeof mark - 1;
    const unsigned char *p = pem, *end = pem + n;
    size_t cap = 0;
    struct cr_roots *r = roots_grow(NULL, &cap, 0);
    unsigned char *der = NULL;
    size_t der_cap = 0;
    while (r && (size_t)(end - p) > ml) {
        p = memchr(p, '-', (size_t)(end - p) - ml);
        if (!p) break;
        if (memcmp(p, mark, ml)) { p++; continue; }
        p += ml;
        const unsigned char *stop = memchr(p, '-', (size_t)(end - p));
        if (!stop) break;                                   /* обрубок файла: блок без конца */
        const size_t need = (size_t)(stop - p) / 4 * 3 + 6;
        if (need > der_cap) {
            free(der);
            der = malloc(der_cap = need);
            if (!der) { free(r); return NULL; }
        }
        struct cr_cert c;
        const size_t dn = unbase64(p, end, der, &p);
        if (!dn || cr_x509_parse(&c, der, dn)) continue;
        const size_t rn = root_put(NULL, &c);
        if (!rn) continue;
        r = roots_grow(r, &cap, rn);
        if (r) { root_put(r->d + r->n, &c); r->n += rn; r->count++; }
    }
    free(der);
    if (r && !r->count) { free(r); return NULL; }
    if (r) { struct cr_roots *q = realloc(r, sizeof *r + r->n); if (q) r = q; }
    return r;
}
struct cr_roots *cr_roots_der(const unsigned char *der, size_t n) {
    struct cr_cert c;
    size_t cap = 0, rn;
    if (cr_x509_parse(&c, der, n) || !(rn = root_put(NULL, &c))) return NULL;
    struct cr_roots *r = roots_grow(NULL, &cap, rn);
    if (r) { r->n = root_put(r->d, &c); r->count = 1; }
    return r;
}
struct cr_roots *cr_roots_join(struct cr_roots *a, struct cr_roots *b) {
    if (!a || !b) return a ? a : b;
    struct cr_roots *q = realloc(a, sizeof *q + a->n + b->n);
    if (!q) { free(a); free(b); return NULL; }
    memcpy(q->d + q->n, b->d, b->n);                        /* записи выровнены на 8 и лежат подряд: порядок сохраняется */
    q->n += b->n;
    q->count += b->count;
    free(b);
    return q;
}
void cr_roots_free(struct cr_roots *r) { free(r); }
size_t cr_roots_mem(const struct cr_roots *r, size_t *count) { if (count) *count = r->count; return sizeof *r + r->n; }

/* ---- путь ---------------------------------------------------------------------------------------- */

#define MAX_CERTS 16
#define MAX_DEPTH 8                                         /* промежуточных в пути */
#define MAX_SIGS 40                                         /* проверок подписи на цепочку: перебор путей не бесплатен */

struct walk {
    const struct cr_roots *r;
    const struct cr_cert *c;                                /* c[0] — лист */
    unsigned n, sigs, path[MAX_DEPTH + 1], depth;           /* path[0..depth-1] — звенья от листа */
    uint32_t used;
    int64_t now;
};

/* Издатель с ограничениями nc и pathlen годен над уже собранным путём. */
static int above_ok(const struct walk *w, struct cr_span nc, int32_t pathlen) {
    int32_t below = 0;                                      /* промежуточных ниже, не считая выписанных самому себе */
    for (unsigned i = 0; i < w->depth; i++) {
        const struct cr_cert *c = &w->c[w->path[i]];
        const int self = same(&c->issuer, &c->subject);
        if (i && !self) below++;
        if (nc.n && (!i || !self) && constraints_ok(nc, c)) return 0;
    }
    return pathlen < 0 || below <= pathlen;
}
static int climb(struct walk *w) {
    const struct cr_cert *top = &w->c[w->path[w->depth - 1]];
    unsigned char id[16];
    name_id(top->issuer, id);
    for (size_t at = 0; at < w->r->n;) {
        struct rrec rec;
        const unsigned char *d = w->r->d + at + sizeof rec;
        memcpy(&rec, w->r->d + at, sizeof rec);
        at += ALIGN8(sizeof rec + rec.a_n + rec.e_n + rec.nc_n);
        if (memcmp(rec.name, id, 16) || rec.from > w->now || rec.to < w->now) continue;
        const struct cr_key k = { rec.type, rec.curve, { d, rec.a_n }, { d + rec.a_n, rec.e_n } };
        const struct cr_span nc = { d + rec.a_n + rec.e_n, rec.nc_n };
        if (!above_ok(w, nc, rec.pathlen) || w->sigs++ >= MAX_SIGS) continue;
        if (cert_signed_by(top, &k)) return 0;
    }
    if (w->depth > MAX_DEPTH) return -1;
    for (unsigned i = 1; i < w->n; i++) {
        const struct cr_cert *c = &w->c[i];
        if (w->used >> i & 1 || !same(&c->subject, &top->issuer)) continue;
        if (!c->ca || c->bad_critical || (c->has_ku && !(c->ku & 32)) || (c->has_eku && !c->eku_server)) continue;
        if (c->from > w->now || c->to < w->now || !above_ok(w, c->nc, c->pathlen) || w->sigs++ >= MAX_SIGS) continue;
        if (!cert_signed_by(top, &c->key)) continue;
        w->used |= 1u << i;
        w->path[w->depth++] = i;
        if (!climb(w)) return 0;
        w->depth--;
        w->used &= ~(1u << i);
    }
    return -1;
}

int cr_x509_verify(const struct cr_roots *r, const unsigned char *const *der, const size_t *der_n, size_t count,
                   const char *host, int64_t now) {
    struct cr_cert *c = malloc(MAX_CERTS * sizeof *c);
    int rc = CR_X509_ECHAIN;
    if (!c) return CR_X509_ENOMEM;
    struct walk w = { .r = r, .c = c, .n = 1, .depth = 1, .used = 1, .now = now };
    if (cr_x509_parse(&c[0], der[0], der_n[0])) { rc = CR_X509_EPARSE; goto out; }
    /* Промежуточный, который не разобрался, пропускается: был нужен — путь не построится, и отказ будет честным. */
    for (size_t i = 1; i < count && w.n < MAX_CERTS; i++) if (!cr_x509_parse(&c[w.n], der[i], der_n[i])) w.n++;
    /* keyUsage листа, если он есть, обязан годиться серверу TLS: подпись, шифрование ключа или согласование. */
    if (c[0].bad_critical || c[0].from > now || c[0].to < now || (c[0].has_eku && !c[0].eku_server) ||
        (c[0].has_ku && !(c[0].ku & (1u | 4u | 16u))) || !host_ok(&c[0], host)) goto out;
    if (!climb(&w)) rc = CR_X509_OK;
out:
    free(c);
    return rc;
}
