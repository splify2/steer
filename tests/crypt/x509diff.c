/* Проверка сертификатов (src/crypt/cr_x509.c) против OpenSSL: свой вердикт, вердикт эталона и ожидание автора.
 *
 *     cc -O2 -Wno-missing-field-initializers -Isrc/crypt -o x509diff tests/crypt/x509diff.c src/crypt/cr_*.c -lcrypto && ./x509diff [случайных цепочек] [зерно]
 *
 * Три части:
 *   1. таблица случаев с известным ответом — по одному правилу на случай;
 *   2. случайные цепочки из тех же кирпичей: вердикты обязаны совпасть в обе стороны;
 *   3. порча: байты верной цепочки меняются, и принятое нами обязан принять эталон (отвергать больше нам можно).
 * Сертификаты выписываются на ходу: закрытых ключей и просроченных файлов в репозитории нет. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include "cr_x509.h"

#define NOW 1800000000L                         /* январь 2027 */
#define DAY 86400L
#define NONE (-1)
enum { K_P256, K_P384, K_RSA, K_ED, K_P256B, K_RSAB, K_N };
static EVP_PKEY *g_key[K_N];
static unsigned long g_n;

#define OK(x) do { if (!(x)) { fprintf(stderr, "x509diff:%d: OpenSSL отказал\n", __LINE__); ERR_print_errors_fp(stderr); exit(2); } } while (0)

static uint64_t g_s = 0x9e3779b97f4a7c15ull;
static uint32_t rnd(void) { g_s ^= g_s << 13; g_s ^= g_s >> 7; g_s ^= g_s << 17; return (uint32_t)(g_s >> 16); }

struct spec {
    const char *cn, *issuer;                    /* имя и имя издателя */
    int key, signer;                            /* ключ и ключ издателя */
    const char *ext[8];                         /* «имя=значение» в записи openssl.cnf */
    long from, to;                              /* сутки от NOW; оба нуля — от -30 до +30 */
    const char *md;                             /* «SHA256», «SHA384», «SHA1»; «PSS» — RSA-PSS с SHA-256 */
};
static void name_of(X509_NAME *n, const char *s) {
    /* «O=Org/CN=имя» или просто имя */
    char b[256];
    snprintf(b, sizeof b, "%s", s);
    for (char *p = strtok(b, "/"); p; p = strtok(NULL, "/")) {
        char *e = strchr(p, '=');
        OK(X509_NAME_add_entry_by_txt(n, e ? (*e = 0, p) : "CN", MBSTRING_UTF8, (unsigned char *)(e ? e + 1 : p), -1, -1, 0));
    }
}
static X509 *mk(const struct spec *s) {
    X509 *x = X509_new();
    OK(X509_set_version(x, 2));
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1 + (long)(rnd() & 0xffffff));
    name_of(X509_get_subject_name(x), s->cn);
    name_of(X509_get_issuer_name(x), s->issuer);
    const int def = !s->from && !s->to;
    ASN1_TIME_set(X509_getm_notBefore(x), NOW + (def ? -30 : s->from) * DAY);
    ASN1_TIME_set(X509_getm_notAfter(x), NOW + (def ? 30 : s->to) * DAY);
    OK(X509_set_pubkey(x, g_key[s->key]));
    for (int i = 0; i < 8 && s->ext[i]; i++) {
        char b[256];
        snprintf(b, sizeof b, "%s", s->ext[i]);
        char *v = strchr(b, '=');
        *v++ = 0;
        X509V3_CTX c;
        X509V3_set_ctx_nodb(&c);
        X509V3_set_ctx(&c, x, x, NULL, NULL, 0);
        X509_EXTENSION *e = X509V3_EXT_nconf(NULL, &c, b, v);
        OK(e && X509_add_ext(x, e, -1));
        X509_EXTENSION_free(e);
    }
    EVP_MD_CTX *m = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pc;
    const int pss = s->md && !strcmp(s->md, "PSS");
    const EVP_MD *md = s->signer == K_ED ? NULL : EVP_get_digestbyname(s->md && !pss ? s->md : "SHA256");
    OK(EVP_DigestSignInit(m, &pc, md, NULL, g_key[s->signer]) > 0);
    if (pss) OK(EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) > 0 && EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, 32) > 0);
    OK(X509_sign_ctx(x, m) > 0);
    EVP_MD_CTX_free(m);
    return x;
}

struct chain { int n; unsigned char *der[20]; size_t len[20]; };           /* der[0] — корень, дальше лист и прочие */
static void put(struct chain *c, X509 *x) {
    unsigned char *o = NULL;
    const int l = i2d_X509(x, &o);
    OK(l > 0);
    c->der[c->n] = malloc((size_t)l);                                       /* своя куча: ASan видит выход за край */
    memcpy(c->der[c->n], o, (size_t)l);
    c->len[c->n++] = (size_t)l;
    OPENSSL_free(o);
    X509_free(x);
}
static void drop(struct chain *c) { for (int i = 0; i < c->n; i++) free(c->der[i]); c->n = 0; }

static int ours(const struct chain *c, const char *host) {
    struct cr_roots *r = cr_roots_der(c->der[0], c->len[0]);
    if (!r) return 0;
    const int rc = cr_x509_verify(r, (const unsigned char *const *)c->der + 1, c->len + 1, (size_t)c->n - 1, host, NOW);
    cr_roots_free(r);
    return rc == CR_X509_OK;
}
static int theirs(const struct chain *c, const char *host, int *why) {
    int rc = 0;
    X509_STORE *st = X509_STORE_new();
    X509_STORE_CTX *sc = X509_STORE_CTX_new();
    STACK_OF(X509) *ch = sk_X509_new_null();
    X509 *x[20] = { 0 };
    *why = -1;
    for (int i = 0; i < c->n; i++) {
        const unsigned char *p = c->der[i];
        x[i] = d2i_X509(NULL, &p, (long)c->len[i]);
        if (!x[i] && i < 2) goto out;
        if (x[i] && p != c->der[i] + c->len[i] && i < 2) goto out;
        if (i && x[i]) sk_X509_push(ch, x[i]);
    }
    X509_STORE_add_cert(st, x[0]);
    OK(X509_STORE_CTX_init(sc, st, x[1], ch));
    X509_VERIFY_PARAM *vp = X509_STORE_CTX_get0_param(sc);
    X509_VERIFY_PARAM_set_time(vp, NOW);
    X509_VERIFY_PARAM_set_purpose(vp, X509_PURPOSE_SSL_SERVER);
    X509_VERIFY_PARAM_set_trust(vp, X509_TRUST_SSL_SERVER);
    X509_VERIFY_PARAM_set_hostflags(vp, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (!X509_VERIFY_PARAM_set1_ip_asc(vp, host)) X509_VERIFY_PARAM_set1_host(vp, host, 0);
    rc = X509_verify_cert(sc) == 1;
    *why = X509_STORE_CTX_get_error(sc);
out:
    ERR_clear_error();
    for (int i = 0; i < c->n; i++) X509_free(x[i]);
    sk_X509_free(ch);
    X509_STORE_CTX_free(sc);
    X509_STORE_free(st);
    return rc;
}

/* ---- таблица ------------------------------------------------------------------------------------ */

#define CA "basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign"
#define SAN(x) "subjectAltName=" x
#define ROOT { "Root", "Root", K_P256, K_P256, { CA } }
#define INT { "Int", "Root", K_P384, K_P256, { CA } }
#define LEAF(...) { "leaf", "Int", K_P256B, K_P384, { __VA_ARGS__ } }
#define GOOD LEAF(SAN("DNS:a.example.com"))
#define OV "1.2.3.4.5=critical,ASN1:NULL"

static const struct {
    const char *name, *host;
    int want;                                   /* наш ответ */
    int ref;                                    /* ответ эталона, если он по делу другой: 2 — тот же */
    struct spec s[12];                          /* корень, лист, промежуточные */
} CASE[] = {
    { "обычная цепочка", "a.example.com", 1, 2, { ROOT, GOOD, INT } },
    { "регистр имени", "A.eXample.COM", 1, 2, { ROOT, GOOD, INT } },
    { "точка в конце имени", "a.example.com.", 1, 0, { ROOT, GOOD, INT } },
    { "лист сразу от корня", "a.example.com", 1, 2, { ROOT, { "l", "Root", K_RSA, K_P256, { SAN("DNS:a.example.com") } } } },
    { "лишний чужой сертификат", "a.example.com", 1, 2, { ROOT, GOOD, { "X", "Y", K_RSA, K_RSAB, { CA } }, INT } },
    { "корень в цепочке", "a.example.com", 1, 2, { ROOT, GOOD, INT, ROOT } },
    { "без промежуточного", "a.example.com", 0, 2, { ROOT, GOOD } },
    { "не то имя", "b.example.com", 0, 2, { ROOT, GOOD, INT } },
    { "имя — хвост", "example.com", 0, 2, { ROOT, GOOD, INT } },
    { "имя длиннее", "x.a.example.com", 0, 2, { ROOT, GOOD, INT } },
    { "без SAN, имя в CN", "leaf", 1, 2, { ROOT, LEAF(NULL), INT } },
    { "без SAN, другое имя в CN", "leaf2", 0, 2, { ROOT, LEAF(NULL), INT } },
    { "без SAN, звёздочка в CN", "a.example.com", 1, 2, { ROOT, { "*.example.com", "Int", K_P256B, K_P384, { NULL } }, INT } },
    { "без SAN, адрес в CN", "192.0.2.1", 0, 2, { ROOT, { "192.0.2.1", "Int", K_P256B, K_P384, { NULL } }, INT } },
    { "без SAN, имя в CN: NC внутри", "a.example.com", 1, 2, { ROOT, { "a.example.com", "Int", K_P256B, K_P384, { NULL } }, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;DNS:example.com" } } } },
    { "без SAN, имя в CN: NC снаружи", "a.example.com", 0, 2, { ROOT, { "a.example.com", "Int", K_P256B, K_P384, { NULL } }, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;DNS:example.org" } } } },
    { "SAN есть, имя только в CN", "leaf", 0, 2, { ROOT, GOOD, INT } },
    { "SAN без DNS, имя в CN", "leaf", 0, 1, { ROOT, LEAF(SAN("IP:192.0.2.1")), INT } },
    { "второе имя SAN", "b.net", 1, 2, { ROOT, LEAF(SAN("DNS:a.example.com,DNS:b.net")), INT } },
    { "звёздочка", "a.example.com", 1, 2, { ROOT, LEAF(SAN("DNS:*.example.com")), INT } },
    { "звёздочка: две метки", "a.b.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:*.example.com")), INT } },
    { "звёздочка: само имя", "example.com", 0, 2, { ROOT, LEAF(SAN("DNS:*.example.com")), INT } },
    { "звёздочка у зоны первого уровня", "example.com", 0, 2, { ROOT, LEAF(SAN("DNS:*.com")), INT } },
    { "звёздочка внутри метки", "abc.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:a*c.example.com")), INT } },
    { "звёздочка не первой", "a.b.com", 0, 2, { ROOT, LEAF(SAN("DNS:a.*.com")), INT } },
    { "звёздочка одна", "a.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:*")), INT } },
    { "адрес IPv4", "192.0.2.1", 1, 2, { ROOT, LEAF(SAN("IP:192.0.2.1")), INT } },
    { "адрес IPv4 не тот", "192.0.2.2", 0, 2, { ROOT, LEAF(SAN("IP:192.0.2.1")), INT } },
    { "адрес IPv6", "2001:db8::1", 1, 2, { ROOT, LEAF(SAN("IP:2001:db8:0:0::1")), INT } },
    { "адрес строкой в DNS", "192.0.2.1", 0, 2, { ROOT, LEAF(SAN("DNS:192.0.2.1")), INT } },
    { "адрес под звёздочкой", "192.0.2.1", 0, 2, { ROOT, LEAF(SAN("DNS:*.0.2.1")), INT } },
    { "лист истёк", "a.example.com", 0, 2, { ROOT, { "leaf", "Int", K_P256B, K_P384, { SAN("DNS:a.example.com") }, -30, -1 }, INT } },
    { "лист ещё не начался", "a.example.com", 0, 2, { ROOT, { "leaf", "Int", K_P256B, K_P384, { SAN("DNS:a.example.com") }, 1, 30 }, INT } },
    { "промежуточный истёк", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA }, -30, -1 } } },
    { "корень истёк", "a.example.com", 0, 2, { { "Root", "Root", K_P256, K_P256, { CA }, -30, -1 }, GOOD, INT } },
    { "сроки после 2050 года", "a.example.com", 1, 2, { { "Root", "Root", K_P256, K_P256, { CA }, -30, 20000 }, GOOD, INT } },
    { "два одноимённых, первый истёк", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA }, -30, -1 }, INT } },
    { "два одноимённых, первый с чужим ключом", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_RSA, K_P256, { CA } }, INT } },
    { "промежуточный без CA", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { "keyUsage=critical,keyCertSign" } } } },
    { "промежуточный CA:FALSE", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { "basicConstraints=CA:FALSE" } } } },
    { "промежуточный без расширений", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { NULL } } } },
    { "промежуточный без keyCertSign", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { "basicConstraints=critical,CA:TRUE", "keyUsage=digitalSignature" } } } },
    { "промежуточный без keyUsage", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { "basicConstraints=critical,CA:TRUE" } } } },
    { "промежуточный с EKU клиента", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "extendedKeyUsage=clientAuth" } } } },
    { "промежуточный с EKU сервера", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "extendedKeyUsage=clientAuth,serverAuth" } } } },
    { "лист с EKU сервера", "a.example.com", 1, 2, { ROOT, LEAF(SAN("DNS:a.example.com"), "extendedKeyUsage=serverAuth"), INT } },
    { "лист с EKU клиента", "a.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:a.example.com"), "extendedKeyUsage=clientAuth"), INT } },
    { "лист с keyUsage подписи", "a.example.com", 1, 2, { ROOT, LEAF(SAN("DNS:a.example.com"), "keyUsage=critical,digitalSignature"), INT } },
    { "лист только с keyCertSign", "a.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:a.example.com"), "keyUsage=critical,keyCertSign"), INT } },
    { "незнакомое критическое у листа", "a.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:a.example.com"), OV), INT } },
    { "незнакомое некритическое у листа", "a.example.com", 1, 2, { ROOT, LEAF(SAN("DNS:a.example.com"), "1.2.3.4.5=ASN1:NULL"), INT } },
    { "незнакомое критическое у промежуточного", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, OV } } } },
    { "незнакомое критическое у лишнего", "a.example.com", 1, 2, { ROOT, GOOD, INT, { "Z", "Root", K_P384, K_P256, { CA, OV } } } },
    { "pathLen 0 хватает", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { "basicConstraints=critical,CA:TRUE,pathlen:0" } } } },
    { "pathLen 0 мало", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Mid", K_P384, K_RSA, { CA } },
        { "Mid", "Root", K_RSA, K_P256, { "basicConstraints=critical,CA:TRUE,pathlen:0" } } } },
    { "pathLen корня мало", "a.example.com", 0, 2, { { "Root", "Root", K_P256, K_P256, { "basicConstraints=critical,CA:TRUE,pathlen:0" } }, GOOD, INT } },
    { "pathLen корня хватает", "a.example.com", 1, 2, { { "Root", "Root", K_P256, K_P256, { "basicConstraints=critical,CA:TRUE,pathlen:1" } }, GOOD, INT } },
    { "подпись не тем ключом", "a.example.com", 0, 2, { ROOT, { "leaf", "Int", K_P256B, K_P256, { SAN("DNS:a.example.com") } }, INT } },
    { "чужой корень с тем же именем", "a.example.com", 0, 2, { { "Root", "Root", K_P256B, K_P256B, { CA } }, GOOD, INT } },
    { "самоподписанный лист", "a.example.com", 0, 2, { ROOT, { "s", "s", K_P256B, K_P256B, { SAN("DNS:a.example.com") } } } },
    { "петля промежуточных", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Two", K_P384, K_RSA, { CA } }, { "Two", "Int", K_RSA, K_P384, { CA } } } },
    { "перекрёстная подпись: два пути, один в корень", "a.example.com", 1, 0, { ROOT, GOOD, { "Int", "Alien", K_P384, K_RSAB, { CA } },
        { "Alien", "Alien", K_RSAB, K_RSAB, { CA } }, INT } },
    { "RSA PKCS#1", "a.example.com", 1, 2, { { "Root", "Root", K_RSA, K_RSA, { CA } }, { "leaf", "Root", K_P256B, K_RSA, { SAN("DNS:a.example.com") }, 0, 0, "SHA384" } } },
    { "RSA-PSS", "a.example.com", 1, 2, { { "Root", "Root", K_RSA, K_RSA, { CA } }, { "leaf", "Root", K_P256B, K_RSA, { SAN("DNS:a.example.com") }, 0, 0, "PSS" } } },
    { "Ed25519", "a.example.com", 1, 2, { { "Root", "Root", K_ED, K_ED, { CA } }, { "leaf", "Root", K_P256B, K_ED, { SAN("DNS:a.example.com") } } } },
    { "ECDSA P-256 с SHA-512", "a.example.com", 1, 2, { ROOT, { "leaf", "Root", K_P256B, K_P256, { SAN("DNS:a.example.com") }, 0, 0, "SHA512" } } },
    { "подпись SHA-1", "a.example.com", 0, 1, { ROOT, { "leaf", "Root", K_P256B, K_P256, { SAN("DNS:a.example.com") }, 0, 0, "SHA1" } } },
    { "NC: имя внутри", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;DNS:example.com" } } } },
    { "NC: имя снаружи", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;DNS:example.org" } } } },
    { "NC: хвост без точки", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;DNS:ample.com" } } } },
    { "NC: запрет", "a.example.com", 0, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,excluded;DNS:example.com" } } } },
    { "NC: запрет другого", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,excluded;DNS:b.example.com" } } } },
    { "NC: запрет под звёздочкой", "a.example.com", 0, 1, { ROOT, LEAF(SAN("DNS:*.example.com")), { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,excluded;DNS:b.example.com" } } } },
    { "NC: лишнее имя листа снаружи", "a.example.com", 0, 2, { ROOT, LEAF(SAN("DNS:a.example.com,DNS:evil.org")), { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=permitted;DNS:example.com" } } } },
    { "NC у корня", "a.example.com", 0, 2, { { "Root", "Root", K_P256, K_P256, { CA, "nameConstraints=critical,permitted;DNS:org" } }, GOOD, INT } },
    { "NC: адрес внутри", "192.0.2.1", 1, 2, { ROOT, LEAF(SAN("IP:192.0.2.1")), { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;IP:192.0.2.0/255.255.255.0" } } } },
    { "NC: адрес снаружи", "192.0.3.1", 0, 2, { ROOT, LEAF(SAN("IP:192.0.3.1")), { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;IP:192.0.2.0/255.255.255.0" } } } },
    { "NC: почта при почте в листе", "a.example.com", 0, 1, { ROOT, LEAF(SAN("DNS:a.example.com,email:x@example.com")), { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;email:example.com" } } } },
    { "NC: почта, в листе её нет", "a.example.com", 1, 2, { ROOT, GOOD, { "Int", "Root", K_P384, K_P256, { CA, "nameConstraints=critical,permitted;email:example.com" } } } },
};

/* ---- */

static int run(const struct spec *s, int n, const char *host, int *ref, int *why, struct chain *keep) {
    struct chain c = { 0 };
    for (int i = 0; i < n; i++) put(&c, mk(&s[i]));
    const int r = ours(&c, host);
    *ref = theirs(&c, host, why);
    g_n++;
    if (keep) *keep = c; else drop(&c);
    return r;
}

static int table(void) {
    int bad = 0;
    for (size_t i = 0; i < sizeof CASE / sizeof CASE[0]; i++) {
        int n = 0, ref, why;
        while (n < 12 && CASE[i].s[n].cn) n++;
        const int got = run(CASE[i].s, n, CASE[i].host, &ref, &why, NULL);
        const int wref = CASE[i].ref == 2 ? CASE[i].want : CASE[i].ref;
        if (got != CASE[i].want) { printf("ПРОВАЛ: %s: приняли=%d, надо %d\n", CASE[i].name, got, CASE[i].want); bad++; }
        if (ref != wref) { printf("ЭТАЛОН: %s: OpenSSL принял=%d (%s), в таблице %d\n", CASE[i].name, ref, X509_verify_cert_error_string(why), wref); bad++; }
    }
    return bad;
}

/* Случайная цепочка глубиной до пяти: у каждого звена с небольшой вероятностью — один из изъянов. */
static int random_chains(unsigned long rounds) {
    static const char *const names[] = { "Root", "I1", "I2", "I3", "I4" };
    static const char *const bc[] = { "basicConstraints=critical,CA:TRUE", "basicConstraints=CA:TRUE", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "basicConstraints=critical,CA:TRUE,pathlen:1", "basicConstraints=critical,CA:TRUE,pathlen:3", "basicConstraints=CA:FALSE" };
    static const char *const ku[] = { "keyUsage=critical,keyCertSign", "keyUsage=keyCertSign,cRLSign,digitalSignature", "keyUsage=digitalSignature" };
    static const char *const eku[] = { "extendedKeyUsage=serverAuth", "extendedKeyUsage=clientAuth", "extendedKeyUsage=clientAuth,serverAuth" };
    static const char *const nc[] = { "nameConstraints=critical,permitted;DNS:example.com", "nameConstraints=permitted;DNS:com,permitted;DNS:org",
        "nameConstraints=critical,excluded;DNS:example.org", "nameConstraints=critical,permitted;DNS:a.example.com,excluded;DNS:b.example.com",
        "nameConstraints=critical,permitted;IP:10.0.0.0/255.0.0.0" };
    static const char *const san[] = { "subjectAltName=DNS:a.example.com", "subjectAltName=DNS:*.example.com,DNS:example.com", "subjectAltName=DNS:b.example.com",
        "subjectAltName=DNS:a.example.com,IP:10.1.2.3", "subjectAltName=DNS:a.example.org,DNS:a.example.com" };
    static const char *const host[] = { "a.example.com", "b.example.com", "10.1.2.3", "example.com", "a.example.org" };
    int bad = 0;
    unsigned long yes = 0;
    for (unsigned long k = 0; k < rounds && bad < 10; k++) {
        struct spec s[6];
        const int depth = 1 + (int)(rnd() % 5);              /* корень и depth - 1 промежуточных */
        int key[6];
        memset(s, 0, sizeof s);
        for (int i = 0; i < depth; i++) {
            int e = 0;
            struct spec *p = &s[i ? i + 1 : 0];
            key[i] = (int)(rnd() % K_N);
            p->cn = names[i];
            p->issuer = names[i ? i - 1 : 0];
            p->key = key[i];
            p->signer = key[i ? i - 1 : 0];
            p->ext[e++] = bc[rnd() % 12 ? rnd() % 2 : rnd() % 6];
            if (rnd() & 1) p->ext[e++] = ku[rnd() % 30 ? rnd() % 2 : 2];
            if (i && rnd() % 6 == 0) p->ext[e++] = eku[rnd() % 8 ? 0 : rnd() % 3];
            if (rnd() % 12 == 0) p->ext[e++] = nc[rnd() % 5];
            if (rnd() % 40 == 0) { p->from = -30; p->to = -1; }
            if (rnd() % 40 == 0) p->ext[e++] = OV;
            if (rnd() % 40 == 0 && i) p->signer = (int)(rnd() % K_N);
        }
        struct spec *l = &s[1];
        int e = 0;
        l->cn = "leaf"; l->issuer = names[depth - 1]; l->key = K_P256B; l->signer = key[depth - 1];
        if (rnd() % 6) l->ext[e++] = san[rnd() % 5];
        else l->cn = host[rnd() % 5];                        /* без SAN имя берётся из CN */
        if (rnd() % 3 == 0) l->ext[e++] = eku[rnd() % 30 ? 0 : rnd() % 3];
        if (rnd() % 3 == 0) l->ext[e++] = "keyUsage=critical,digitalSignature";
        if (rnd() % 40 == 0) { l->from = 1; l->to = 9; }
        for (int i = 0; i <= depth; i++) {
            const int sk = s[i].signer;
            s[i].md = (sk == K_RSA || sk == K_RSAB) && rnd() % 4 == 0 ? "PSS" : rnd() & 1 ? "SHA256" : "SHA384";
        }
        for (int i = depth; i > 2; i--) {                    /* порядок промежуточных безразличен */
            const int j = 2 + (int)(rnd() % (unsigned)(i - 1));
            const struct spec t = s[i]; s[i] = s[j]; s[j] = t;
        }
        int ref, why;
        struct chain c;
        const char *h = host[rnd() % 4 ? 0 : rnd() % 5];
        const int got = run(s, depth + 1, h, &ref, &why, &c);
        yes += (unsigned long)got;
        if (got != ref) {
            printf("РАСХОЖДЕНИЕ: цепочка %lu, узел %s: мы %d, OpenSSL %d (%s)\n", k, h, got, ref, X509_verify_cert_error_string(why));
            for (int i = 0; i <= depth; i++) {
                printf("  %s <- %s", s[i].cn, s[i].issuer);
                for (int j = 0; j < 8 && s[i].ext[j]; j++) printf(" [%s]", s[i].ext[j]);
                printf(" подпись %d/%s срок %ld..%ld\n", s[i].signer, s[i].md, s[i].from, s[i].to);
            }
            bad++;
        }
        /* Порча: по одному-двум байтам в случайном сертификате. */
        if (got)
            for (int t = 0; t < 40; t++) {
                const int w = (int)(rnd() % (unsigned)c.n);
                const size_t a = rnd() % c.len[w], b = rnd() % c.len[w];
                const unsigned char oa = c.der[w][a], ob = c.der[w][b];
                c.der[w][a] ^= (unsigned char)(1u << (rnd() & 7));
                if (rnd() & 1) c.der[w][b] = (unsigned char)rnd();
                const int g2 = ours(&c, h);
                /* Порченому корню эталон припоминает издателя и подпись, а мы у корня берём только имя, ключ, срок
                 * и ограничения: корень — предмет доверия, а не проверки. Здесь важно лишь, что разбор уцелел. */
                const int r2 = g2 && w ? theirs(&c, h, &why) : g2;
                g_n++;
                if (g2 && !r2) { printf("РАСХОЖДЕНИЕ: порча (серт. %d, байты %zu и %zu) принята нами, OpenSSL: %s\n", w, a, b, X509_verify_cert_error_string(why)); bad++; }
                c.der[w][b] = ob;
                c.der[w][a] = oa;
            }
        drop(&c);
    }
    printf("x509diff: случайных цепочек %lu, из них верных %lu\n", rounds, yes);
    return bad;
}

int main(int argc, char **argv) {
    const unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 0) : 400;
    if (argc > 2) g_s ^= strtoull(argv[2], NULL, 0) * 0x2545f4914f6cdd1dull;
    OK(g_key[K_P256] = EVP_EC_gen("P-256"));
    OK(g_key[K_P256B] = EVP_EC_gen("P-256"));
    OK(g_key[K_P384] = EVP_EC_gen("P-384"));
    OK(g_key[K_RSA] = EVP_RSA_gen(2048));
    OK(g_key[K_RSAB] = EVP_RSA_gen(2048));
    OK(g_key[K_ED] = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519"));
    const int bad = table() + random_chains(rounds);
    if (bad) { printf("x509diff: расхождений %d\n", bad); return 1; }
    printf("x509diff: %zu случаев таблицы, всего вердиктов %lu — расхождений нет\n", sizeof CASE / sizeof CASE[0], g_n);
    return 0;
}
