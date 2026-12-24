/* RSA: проверка подписей PKCS#1 v1.5 и PSS (RFC 8017). Закрытого ключа у steer нет, все входы открытые. */
#include "cr_mp.h"

#define RN (CR_RSA_MAX / MPW_BYTES)
#define RSA_MIN 128                                         /* модуль короче 1024 бит — отказ */

/* out = sig^e mod n, длиной с модуль. -1 — ключ или подпись негодные. */
CR_SMALL static int rsa_public(const unsigned char *n, size_t n_n, const unsigned char *e, size_t e_n,
                               const unsigned char *sig, size_t sig_n, unsigned char *out) {
    mpw m[RN], x[RN], a[RN], t[RN + 1];
    unsigned char b[CR_RSA_MAX];
    while (n_n && !*n) { n++; n_n--; }
    while (e_n && !*e) { e++; e_n--; }
    if (n_n < RSA_MIN || n_n > CR_RSA_MAX || !(n[n_n - 1] & 1) || sig_n != n_n) return -1;
    /* Показатель нечётный, от трёх; длиннее 64 бит не бывает, а время проверки задаёт именно он. */
    if (!e_n || e_n > 8 || !(e[e_n - 1] & 1) || (e_n == 1 && e[0] < 3)) return -1;
    const int k = (int)((n_n + MPW_BYTES - 1) / MPW_BYTES), pad = k * MPW_BYTES - (int)n_n;
    memset(b, 0, sizeof b);
    memcpy(b + pad, n, n_n);
    mp_load(m, k, b);
    memcpy(b + pad, sig, n_n);
    mp_load(a, k, b);
    if (!mp_sub(t, a, m, k)) return -1;                     /* подпись не меньше модуля */
    mpw m0 = 1;
    for (int i = 0; i < 6; i++) m0 *= 2 - m[0] * m0;
    m0 = (mpw)0 - m0;
    /* R mod m, затем R*2^h удвоениями и возведением в квадрат до R*2^бит — то есть R^2 mod m. */
    const int bits = k * MPW_BITS;
    int lead = 0;
    while (!(m[k - 1] >> (MPW_BITS - 1 - lead) & 1)) lead++;
    memset(x, 0, sizeof x);
    x[k - 1] = (mpw)1 << (MPW_BITS - 1 - lead);             /* 2^(bits-1-lead) <= m; дальше — удвоения по модулю */
    int h = bits, sq = 0;
    while (!(h & 1) && h > 32) { h >>= 1; sq++; }
    for (int i = 0; i < h + 1 + lead; i++) {
        const mpw top = mp_add(x, x, x, k);
        memcpy(t, x, (size_t)k * MPW_BYTES);
        mp_redc1(x, t, top, m, k);
    }
    while (sq--) cr_mp_mont(x, x, x, m, m0, k, t);
    cr_mp_mont(a, a, x, m, m0, k, t);
    memcpy(x, a, sizeof x);
    int top = 7;
    while (!(e[0] >> top & 1)) top--;
    for (int i = (int)(e_n - 1) * 8 + top - 1; i >= 0; i--) {
        cr_mp_mont(x, x, x, m, m0, k, t);
        if (e[e_n - 1 - (size_t)i / 8] >> (i & 7) & 1) cr_mp_mont(x, x, a, m, m0, k, t);
    }
    memset(a, 0, sizeof a);
    a[0] = 1;
    cr_mp_mont(x, x, a, m, m0, k, t);
    mp_store(b, x, k);
    memcpy(out, b + pad, n_n);
    return (int)n_n;
}

/* DigestInfo до самого хеша: SEQUENCE { SEQUENCE { OID, NULL }, OCTET STRING }. У SHA-2 различаются
 * только последний байт OID и длины; прочие хеши подписывать сертификаты вправе не должны. */
CR_SMALL int cr_rsa_verify_pkcs1(const unsigned char *n, size_t n_n, const unsigned char *e, size_t e_n, int alg,
                                 const unsigned char *digest, const unsigned char *sig, size_t sig_n) {
    static const unsigned char di[19] = { 0x30, 0, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0, 0x05, 0x00, 0x04, 0 };
    unsigned char em[CR_RSA_MAX], want[CR_RSA_MAX];
    const size_t h = cr_hash_len(alg);
    unsigned char oid;
    switch (alg) {
        case CR_SHA256: oid = 1; break;
        case CR_SHA384: oid = 2; break;
        case CR_SHA512: oid = 3; break;
        case CR_SHA224: oid = 4; break;
        default: return -1;
    }
    const int k = rsa_public(n, n_n, e, e_n, sig, sig_n, em);
    if (k < 0) return -1;
    /* Эталон собирается целиком и сравнивается целиком: искать DigestInfo внутри значило бы принять подделку. */
    unsigned char *t = want + k - h - sizeof di;
    memset(want, 0xff, (size_t)k);
    want[0] = 0; want[1] = 1; t[-1] = 0;
    memcpy(t, di, sizeof di);
    t[1] = (unsigned char)(17 + h); t[14] = oid; t[18] = (unsigned char)h;
    memcpy(t + sizeof di, digest, h);
    return cr_diff(em, want, (size_t)k) ? -1 : 0;
}

CR_SMALL int cr_rsa_verify_pss(const unsigned char *n, size_t n_n, const unsigned char *e, size_t e_n, int alg,
                               const unsigned char *digest, const unsigned char *sig, size_t sig_n) {
    unsigned char buf[CR_RSA_MAX], out[CR_HASH_MAX];
    const size_t h = cr_hash_len(alg);
    if (alg != CR_SHA256 && alg != CR_SHA384 && alg != CR_SHA512) return -1;
    while (n_n && !*n) { n++; n_n--; }
    const int k = rsa_public(n, n_n, e, e_n, sig, sig_n, buf);
    if (k < 0) return -1;
    /* emBits — на бит короче модуля: при модуле из целых байт плюс бит впереди лишний нулевой байт. */
    unsigned lead = 0;                                      /* нулевых бит сверху первого байта модуля */
    while (!(n[0] >> (7 - lead) & 1)) lead++;
    unsigned char *em = buf;
    size_t em_n = (size_t)k;
    unsigned top = lead + 1;                                /* бит em[0], которым положено быть нулём */
    if (top == 8) { if (*em++) return -1; em_n--; top = 0; }
    if (em_n < h + 2 || em[em_n - 1] != 0xbc) return -1;
    const size_t db = em_n - h - 1;
    const unsigned char *hh = em + db;
    if (top && em[0] >> (8 - top)) return -1;
    struct cr_hash c;
    unsigned char ctr[4] = { 0 };
    for (size_t i = 0; i < db; i += h, ctr[3]++) {          /* MGF1; db < 1024, счётчику хватает байта */
        cr_hash_init(&c, alg);
        cr_hash_update(&c, hh, h);
        cr_hash_update(&c, ctr, 4);
        cr_hash_final(&c, out);
        for (size_t j = 0; j < h && i + j < db; j++) em[i + j] ^= out[j];
    }
    if (top) em[0] &= (unsigned char)(0xff >> top);
    size_t i = 0;
    while (i < db && !em[i]) i++;
    if (i == db || em[i] != 1) return -1;                   /* PS || 01 || соль; соль — любой длины */
    i++;
    static const unsigned char zero[8];
    cr_hash_init(&c, alg);
    cr_hash_update(&c, zero, 8);
    cr_hash_update(&c, digest, h);
    cr_hash_update(&c, em + i, db - i);
    cr_hash_final(&c, out);
    return cr_diff(out, hh, h) ? -1 : 0;
}
