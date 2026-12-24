/* Кривые P-256 и P-384: ключи, ECDH, подпись P-256 и проверка ECDSA (FIPS 186-5, SEC 1, RFC 6979).
 *
 * Точки — проективные (x = X/Z), сложение и удвоение — ПОЛНЫМИ формулами Ренеша-Костелло-Батины (2015/1060,
 * алгоритмы 4 и 6 для a = -3): они верны для любых входов, включая равные точки и бесконечность, поэтому у
 * умножения нет особых случаев, на которых ветвятся и ошибаются. Умножение на секрет — окно в четыре бита с
 * чтением таблицы целиком. Проверка подписи берёт открытые числа и пропускает нулевые окна. */
#include "cr_mp.h"

#define NMAX (384 / MPW_BITS)
#define N256 (256 / MPW_BITS)
#define N384 (384 / MPW_BITS)

struct ec {
    int n;                                                  /* слов */
    mpw p0, q0;                                             /* -p^-1 и -q^-1 mod 2^слово */
    mpw p[NMAX], prr[NMAX], q[NMAX], qrr[NMAX];             /* rr = 2^(2*бит) mod m */
    mpw b[NMAX], gx[NMAX], gy[NMAX];                        /* в форме Монтгомери */
};
static const struct ec P256 = {
    N256, 1, (mpw)0xccd1c8aaee00bc4full,
    { MPW(0xffffffffffffffff), MPW(0x00000000ffffffff), MPW(0x0000000000000000), MPW(0xffffffff00000001) },
    { MPW(0x0000000000000003), MPW(0xfffffffbffffffff), MPW(0xfffffffffffffffe), MPW(0x00000004fffffffd) },
    { MPW(0xf3b9cac2fc632551), MPW(0xbce6faada7179e84), MPW(0xffffffffffffffff), MPW(0xffffffff00000000) },
    { MPW(0x83244c95be79eea2), MPW(0x4699799c49bd6fa6), MPW(0x2845b2392b6bec59), MPW(0x66e12d94f3d95620) },
    { MPW(0xd89cdf6229c4bddf), MPW(0xacf005cd78843090), MPW(0xe5a220abf7212ed6), MPW(0xdc30061d04874834) },
    { MPW(0x79e730d418a9143c), MPW(0x75ba95fc5fedb601), MPW(0x79fb732b77622510), MPW(0x18905f76a53755c6) },
    { MPW(0xddf25357ce95560a), MPW(0x8b4ab8e4ba19e45c), MPW(0xd2e88688dd21f325), MPW(0x8571ff1825885d85) },
};
static const struct ec P384 = {
    N384, (mpw)0x0000000100000001ull, (mpw)0x6ed46089e88fdc45ull,
    { MPW(0x00000000ffffffff), MPW(0xffffffff00000000), MPW(0xfffffffffffffffe), MPW(0xffffffffffffffff), MPW(0xffffffffffffffff), MPW(0xffffffffffffffff) },
    { MPW(0xfffffffe00000001), MPW(0x0000000200000000), MPW(0xfffffffe00000000), MPW(0x0000000200000000), MPW(0x0000000000000001), MPW(0x0000000000000000) },
    { MPW(0xecec196accc52973), MPW(0x581a0db248b0a77a), MPW(0xc7634d81f4372ddf), MPW(0xffffffffffffffff), MPW(0xffffffffffffffff), MPW(0xffffffffffffffff) },
    { MPW(0x2d319b2419b409a9), MPW(0xff3d81e5df1aa419), MPW(0xbc3e483afcb82947), MPW(0xd40d49174aab1cc5), MPW(0x3fb05b7a28266895), MPW(0x0c84ee012b39bf21) },
    { MPW(0x081188719d412dcc), MPW(0xf729add87a4c32ec), MPW(0x77f2209b1920022e), MPW(0xe3374bee94938ae2), MPW(0xb62b21f41f022094), MPW(0xcd08114b604fbff9) },
    { MPW(0x3dd0756649c0b528), MPW(0x20e378e2a0d6ce38), MPW(0x879c3afc541b4d6e), MPW(0x6454868459a30eff), MPW(0x812ff723614ede2b), MPW(0x4d3aadc2299e1513) },
    { MPW(0x23043dad4b03a4fe), MPW(0xa1bfa8bf7bb4a9ac), MPW(0x8bade7562e83b050), MPW(0xc6c3521968f4ffd9), MPW(0xdd8002263969a840), MPW(0x2b78abc25a15c5e9) },
};
static const struct ec *ec_of(int curve) { return curve == CR_P256 ? &P256 : curve == CR_P384 ? &P384 : NULL; }

/* ---- поле ------------------------------------------------------------------------------------- */

#ifdef CR_64
CR_INLINE void mul256(mpw *r, const mpw *a, const mpw *b) {
    mpw t[N256 + 1];
    mp_montu(r, a, b, P256.p, 1, N256, t);
}
#else
/* p = 2^256 - 2^224 + 2^192 + 2^96 - 1, и -p^-1 mod 2^32 = 1: частное q — само младшее слово, а q*p — четыре
 * сложения. Приведение без единого умножения: на MIPS и ARM это половина работы. */
CR_INLINE void mul256(mpw *r, const mpw *a, const mpw *b) {
    uint32_t t[16], q[8], hi[8], c = 0;
    for (int j = 0; j < 8; j++) t[j] = mp_muladd2(a[j], b[0], 0, c, &c);    /* первая строка пишет t сама: обнулять его незачем */
    t[8] = c;
    for (int i = 1; i < 8; i++) {
        c = 0;
        for (int j = 0; j < 8; j++) t[i + j] = mp_muladd2(a[j], b[i], t[i + j], c, &c);
        t[i + 8] = c;
    }
    int64_t s = 0;
    CR_UNROLL
    for (int k = 0; k < 16; k++) {
        s += t[k];
        if (k >= 3 && k < 11) s += q[k - 3];
        if (k >= 6 && k < 14) s += q[k - 6];
        if (k >= 7 && k < 15) s -= q[k - 7];
        if (k >= 8) s += q[k - 8];
        if (k < 8) { q[k] = (uint32_t)s; s -= q[k]; }       /* - q*2^(32k): младшее слово обнулилось */
        else hi[k - 8] = (uint32_t)s;
        s >>= 32;
    }
    mp_redc1(r, hi, (mpw)s, P256.p, 8);
}
#endif
CR_INLINE void mul384(mpw *r, const mpw *a, const mpw *b) {
    mpw t[N384 + 1];
    mp_montu(r, a, b, P384.p, (mpw)0x0000000100000001ull, N384, t);
}
CR_NOINLINE static void fmul(const struct ec *c, mpw *r, const mpw *a, const mpw *b) {
    if (c->n == N256) mul256(r, a, b); else mul384(r, a, b);
}
CR_NOINLINE static void fadd(const struct ec *c, mpw *r, const mpw *a, const mpw *b) {
    mpw t[NMAX];
    if (c->n == N256) mp_modadd(r, a, b, P256.p, N256, t); else mp_modadd(r, a, b, P384.p, N384, t);
}
CR_NOINLINE static void fsub(const struct ec *c, mpw *r, const mpw *a, const mpw *b) {
    mpw t[NMAX];
    if (c->n == N256) mp_modsub(t, a, b, P256.p, N256); else mp_modsub(t, a, b, P384.p, N384);
    memcpy(r, t, sizeof t);
}
/* a^(m-2) — обратное по простому модулю в форме Монтгомери. Показатель открытый. one — это 2^бит mod m. */
CR_SMALL static void mod_inv(mpw *r, const mpw *a, const mpw *m, mpw m0, const mpw *rr, int n) {
    mpw x[NMAX], e[NMAX], y[NMAX], t[NMAX + 1];
    const mpw one[NMAX] = { 1 }, two[NMAX] = { 2 };
    mp_sub(e, m, two, n);
    memcpy(y, a, (size_t)n * MPW_BYTES);
    cr_mp_mont(x, rr, one, m, m0, n, t);
    for (int i = n * MPW_BITS - 1; i >= 0; i--) {
        cr_mp_mont(x, x, x, m, m0, n, t);
        if (e[i / MPW_BITS] >> (i % MPW_BITS) & 1) cr_mp_mont(x, x, y, m, m0, n, t);
    }
    memcpy(r, x, (size_t)n * MPW_BYTES);
    cr_wipe(x, sizeof x); cr_wipe(y, sizeof y); cr_wipe(t, sizeof t);
}

/* ---- точки ------------------------------------------------------------------------------------- */

struct pt { mpw x[NMAX], y[NMAX], z[NMAX]; };

#define MUL(r, a, b) fmul(c, r, a, b)
#define ADD(r, a, b) fadd(c, r, a, b)
#define SUB(r, a, b) fsub(c, r, a, b)
static void pt_add(const struct ec *c, struct pt *r, const struct pt *p, const struct pt *q) {
    mpw t0[NMAX], t1[NMAX], t2[NMAX], t3[NMAX], t4[NMAX], x[NMAX], y[NMAX], z[NMAX];
    MUL(t0, p->x, q->x); MUL(t1, p->y, q->y); MUL(t2, p->z, q->z);
    ADD(t3, p->x, p->y); ADD(t4, q->x, q->y); MUL(t3, t3, t4);
    ADD(t4, t0, t1); SUB(t3, t3, t4);
    ADD(t4, p->y, p->z); ADD(x, q->y, q->z); MUL(t4, t4, x);
    ADD(x, t1, t2); SUB(t4, t4, x);
    ADD(x, p->x, p->z); ADD(y, q->x, q->z); MUL(x, x, y);
    ADD(y, t0, t2); SUB(y, x, y);
    MUL(z, c->b, t2); SUB(x, y, z);
    ADD(z, x, x); ADD(x, x, z);
    SUB(z, t1, x); ADD(x, t1, x);
    MUL(y, c->b, y);
    ADD(t1, t2, t2); ADD(t2, t1, t2);
    SUB(y, y, t2); SUB(y, y, t0);
    ADD(t1, y, y); ADD(y, t1, y);
    ADD(t1, t0, t0); ADD(t0, t1, t0); SUB(t0, t0, t2);
    MUL(t1, t4, y); MUL(t2, t0, y);
    MUL(y, x, z); ADD(y, y, t2);
    MUL(x, t3, x); SUB(x, x, t1);
    MUL(z, t4, z); MUL(t1, t3, t0); ADD(z, z, t1);
    memcpy(r->x, x, sizeof x); memcpy(r->y, y, sizeof y); memcpy(r->z, z, sizeof z);
}
static void pt_dbl(const struct ec *c, struct pt *r, const struct pt *p) {
    mpw t0[NMAX], t1[NMAX], t2[NMAX], t3[NMAX], x[NMAX], y[NMAX], z[NMAX];
    MUL(t0, p->x, p->x); MUL(t1, p->y, p->y); MUL(t2, p->z, p->z);
    MUL(t3, p->x, p->y); ADD(t3, t3, t3);
    MUL(z, p->x, p->z); ADD(z, z, z);
    MUL(y, c->b, t2); SUB(y, y, z);
    ADD(x, y, y); ADD(y, x, y);
    SUB(x, t1, y); ADD(y, t1, y);
    MUL(y, x, y); MUL(x, x, t3);
    ADD(t3, t2, t2); ADD(t2, t2, t3);
    MUL(z, c->b, z); SUB(z, z, t2); SUB(z, z, t0);
    ADD(t3, z, z); ADD(z, z, t3);
    ADD(t3, t0, t0); ADD(t0, t3, t0); SUB(t0, t0, t2);
    MUL(t0, t0, z); ADD(y, y, t0);
    MUL(t0, p->y, p->z); ADD(t0, t0, t0);
    MUL(z, t0, z); SUB(x, x, z);
    MUL(z, t0, t1); ADD(z, z, z); ADD(z, z, z);
    memcpy(r->x, x, sizeof x); memcpy(r->y, y, sizeof y); memcpy(r->z, z, sizeof z);
}
#undef MUL
#undef ADD
#undef SUB

/* 1 в форме Монтгомери. */
CR_SMALL static void fone(const struct ec *c, mpw *r) {
    const mpw one[NMAX] = { 1 };
    fmul(c, r, c->prr, one);
}
CR_SMALL static void pt_table(const struct ec *c, struct pt t[16], const struct pt *p) {       /* 0..15 раз по p */
    memset(&t[0], 0, sizeof t[0]);
    fone(c, t[0].y);
    t[1] = *p;
    for (int i = 2; i < 16; i++) {
        if (i & 1) pt_add(c, &t[i], &t[i - 1], p);
        else pt_dbl(c, &t[i], &t[i / 2]);
    }
}
CR_SMALL static void pt_base(const struct ec *c, struct pt *g) {
    memset(g, 0, sizeof *g);
    memcpy(g->x, c->gx, sizeof g->x);
    memcpy(g->y, c->gy, sizeof g->y);
    fone(c, g->z);
}
/* r = k*p, k — big-endian, секретный. */
static void pt_mul(const struct ec *c, struct pt *r, const struct pt *p, const unsigned char *k) {
    struct { struct pt t[16], s, a; } w;
    pt_table(c, w.t, p);
    w.a = w.t[0];
    for (int i = 0; i < c->n * MPW_BYTES * 2; i++) {
        if (i) for (int d = 0; d < 4; d++) pt_dbl(c, &w.a, &w.a);
        const mpw digit = (mpw)(k[i / 2] >> (i & 1 ? 0 : 4)) & 15;
        memset(&w.s, 0, sizeof w.s);
        for (mpw j = 0; j < 16; j++) {
            const mpw m = mp_zmask(j ^ digit);
            const mpw *from = (const mpw *)&w.t[j];
            mpw *to = (mpw *)&w.s;
            for (int l = 0; l < 3 * NMAX; l++) to[l] |= from[l] & m;
        }
        pt_add(c, &w.a, &w.a, &w.s);
    }
    *r = w.a;
    cr_wipe(&w, sizeof w);
}
/* Аффинные координаты байтами. Точка — не бесконечность (скаляр в [1, n), порядок кривой простой). */
CR_SMALL static void pt_affine(const struct ec *c, const struct pt *p, unsigned char *x, unsigned char *y) {
    const mpw one[NMAX] = { 1 };
    mpw zi[NMAX], v[NMAX];
    mod_inv(zi, p->z, c->p, c->p0, c->prr, c->n);
    fmul(c, v, p->x, zi);
    fmul(c, v, v, one);
    mp_store(x, v, c->n);
    if (y) {
        fmul(c, v, p->y, zi);
        fmul(c, v, v, one);
        mp_store(y, v, c->n);
    }
    cr_wipe(zi, sizeof zi); cr_wipe(v, sizeof v);
}
/* 04||X||Y -> точка; координаты меньше p и на кривой. */
CR_SMALL static int pt_parse(const struct ec *c, struct pt *p, const unsigned char *pub, size_t pub_n) {
    const size_t sz = (size_t)c->n * MPW_BYTES;
    mpw l[NMAX], r[NMAX], t[NMAX];
    if (pub_n != 1 + 2 * sz || pub[0] != 4) return -1;
    memset(p, 0, sizeof *p);
    mp_load(p->x, c->n, pub + 1);
    mp_load(p->y, c->n, pub + 1 + sz);
    if (!mp_sub(t, p->x, c->p, c->n) || !mp_sub(t, p->y, c->p, c->n)) return -1;
    fmul(c, p->x, p->x, c->prr);
    fmul(c, p->y, p->y, c->prr);
    fone(c, p->z);
    fmul(c, l, p->y, p->y);
    fmul(c, r, p->x, p->x);
    for (int i = 0; i < 3; i++) fsub(c, r, r, p->z);
    fmul(c, r, r, p->x);
    fadd(c, r, r, c->b);
    fsub(c, l, l, r);
    return mp_or(l, c->n) ? -1 : 0;                         /* y^2 = x^3 - 3x + b */
}

/* ---- ключи ------------------------------------------------------------------------------------- */

size_t cr_ec_size(int curve) { return curve == CR_P256 ? 32 : curve == CR_P384 ? 48 : 0; }

/* Единицы, если 0 < k < n. Время от k не зависит. */
static mpw scalar_ok(const struct ec *c, const unsigned char *k) {
    mpw v[NMAX], t[NMAX];
    mp_load(v, c->n, k);
    const mpw below = mp_hide((mpw)0 - mp_sub(t, v, c->q, c->n)), nz = ~mp_zmask(mp_or(v, c->n));
    cr_wipe(v, sizeof v); cr_wipe(t, sizeof t);
    const mpw ok = below & nz;
    CR_PUBLIC(&ok, sizeof ok);
    return ok;
}

int cr_ec_public(int curve, const unsigned char *priv, unsigned char *pub) {
    const struct ec *c = ec_of(curve);
    struct pt g;
    if (!c || !scalar_ok(c, priv)) return -1;
    pt_base(c, &g);
    pt_mul(c, &g, &g, priv);
    pub[0] = 4;
    pt_affine(c, &g, pub + 1, pub + 1 + c->n * MPW_BYTES);
    cr_wipe(&g, sizeof g);
    return 0;
}

int cr_ecdh(int curve, const unsigned char *priv, const unsigned char *pub, size_t pub_n, unsigned char *out) {
    const struct ec *c = ec_of(curve);
    struct pt p;
    if (!c || !scalar_ok(c, priv) || pt_parse(c, &p, pub, pub_n)) return -1;
    pt_mul(c, &p, &p, priv);
    pt_affine(c, &p, out, NULL);
    cr_wipe(&p, sizeof p);
    return 0;
}

int cr_ec_keygen(int curve, unsigned char *priv, unsigned char *pub) {
    const struct ec *c = ec_of(curve);
    if (!c) return -1;
    do {
        if (cr_random(priv, cr_ec_size(curve))) return -1;
    } while (!scalar_ok(c, priv));                          /* вероятность повтора — 2^-32 и меньше */
    return cr_ec_public(curve, priv, pub);
}

/* ---- ECDSA ------------------------------------------------------------------------------------- */

/* Хеш -> число: старшие байты по длине порядка, затем по модулю n (хватает одного вычитания). */
static void digest_num(const struct ec *c, mpw *e, const unsigned char *d, size_t dn) {
    unsigned char b[CR_EC_MAX] = { 0 };
    mpw v[NMAX];
    const size_t sz = (size_t)c->n * MPW_BYTES;
    if (dn > sz) dn = sz;
    memcpy(b + sz - dn, d, dn);
    mp_load(v, c->n, b);
    mp_redc1(e, v, 0, c->q, c->n);
}

int cr_p256_sign(const unsigned char priv[32], const unsigned char digest[32], unsigned char r[32], unsigned char s[32]) {
    const struct ec *c = &P256;
    const mpw one[N256] = { 1 };
    struct { struct pt g; mpw k[N256], d[N256], e[N256], x[N256], t[N256 + 1]; unsigned char kb[32], v[32], hk[32], eb[32]; struct cr_hmac m; } w;
    int rc = -1;
    if (!scalar_ok(c, priv)) return -1;
    digest_num(c, w.e, digest, 32);
    mp_store(w.eb, w.e, N256);
    /* RFC 6979, 3.2: K и V из ключа и хеша; k зависит от обоих, случайность не нужна вовсе. */
    memset(w.v, 1, 32);
    memset(w.hk, 0, 32);
    for (unsigned char sep = 0; sep < 2; sep++) {
        cr_hmac_init(&w.m, CR_SHA256, w.hk, 32);
        cr_hmac_update(&w.m, w.v, 32);
        cr_hmac_update(&w.m, &sep, 1);
        cr_hmac_update(&w.m, priv, 32);
        cr_hmac_update(&w.m, w.eb, 32);
        cr_hmac_final(&w.m, w.hk);
        cr_hmac(CR_SHA256, w.hk, 32, w.v, 32, w.v);
    }
    for (int tries = 0; tries < 64 && rc; tries++) {
        static const unsigned char zero;
        if (tries) {
            cr_hmac_init(&w.m, CR_SHA256, w.hk, 32);
            cr_hmac_update(&w.m, w.v, 32);
            cr_hmac_update(&w.m, &zero, 1);
            cr_hmac_final(&w.m, w.hk);
            cr_hmac(CR_SHA256, w.hk, 32, w.v, 32, w.v);
        }
        cr_hmac(CR_SHA256, w.hk, 32, w.v, 32, w.v);
        memcpy(w.kb, w.v, 32);
        if (!scalar_ok(c, w.kb)) continue;
        pt_base(c, &w.g);
        pt_mul(c, &w.g, &w.g, w.kb);
        pt_affine(c, &w.g, r, NULL);
        CR_PUBLIC(r, 32);
        mp_load(w.k, N256, r);
        mp_redc1(w.x, w.k, 0, c->q, N256);                  /* r = x mod n (p < 2n) */
        if (!mp_or(w.x, N256)) continue;
        mp_store(r, w.x, N256);
        /* s = k^-1 (e + r d) */
        mp_load(w.k, N256, w.kb);
        mp_load(w.d, N256, priv);
        cr_mp_mont(w.k, w.k, c->qrr, c->q, c->q0, N256, w.t);
        mod_inv(w.k, w.k, c->q, c->q0, c->qrr, N256);
        cr_mp_mont(w.x, w.x, c->qrr, c->q, c->q0, N256, w.t);
        cr_mp_mont(w.x, w.x, w.d, c->q, c->q0, N256, w.t);
        mp_modadd(w.x, w.x, w.e, c->q, N256, w.t);
        cr_mp_mont(w.x, w.x, c->qrr, c->q, c->q0, N256, w.t);
        cr_mp_mont(w.x, w.x, w.k, c->q, c->q0, N256, w.t);
        cr_mp_mont(w.x, w.x, one, c->q, c->q0, N256, w.t);
        CR_PUBLIC(w.x, sizeof w.x);
        if (!mp_or(w.x, N256)) continue;
        mp_store(s, w.x, N256);
        rc = 0;
    }
    cr_wipe(&w, sizeof w);
    return rc;
}

/* INTEGER из DER: неотрицательный, в кратчайшей записи, не длиннее sz; в out — ровно sz байт. */
CR_SMALL static int der_uint(const unsigned char **p, const unsigned char *end, unsigned char *out, size_t sz) {
    const unsigned char *q = *p;
    if (end - q < 3 || q[0] != 2 || q[1] > 127 || !q[1] || q[1] > end - q - 2) return -1;
    size_t n = q[1];
    q += 2;
    *p = q + n;
    if (q[0] & 128) return -1;
    if (!q[0] && n > 1) {
        if (!(q[1] & 128)) return -1;
        q++; n--;
    }
    if (n > sz) return -1;
    memset(out, 0, sz - n);
    memcpy(out + sz - n, q, n);
    return 0;
}

CR_SMALL int cr_ecdsa_verify(int curve, const unsigned char *pub, size_t pub_n, const unsigned char *digest, size_t digest_n,
                             const unsigned char *sig, size_t sig_n) {
    const struct ec *c = ec_of(curve);
    if (!c) return -1;
    const int n = c->n;
    const size_t sz = (size_t)n * MPW_BYTES;
    unsigned char rb[CR_EC_MAX], sb[CR_EC_MAX];
    struct pt p, a, tg[16], tq[16];
    mpw r[NMAX], s[NMAX], e[NMAX], t[NMAX + 1];
    /* SEQUENCE { r, s } без лишнего хвоста; больше 127 байт подпись P-384 не бывает. */
    if (sig_n < 8 || sig[0] != 0x30 || sig[1] > 127 || (size_t)sig[1] + 2 != sig_n) return -1;
    const unsigned char *q = sig + 2, *end = sig + sig_n;
    if (der_uint(&q, end, rb, sz) || der_uint(&q, end, sb, sz) || q != end) return -1;
    if (!scalar_ok(c, rb) || !scalar_ok(c, sb) || pt_parse(c, &p, pub, pub_n)) return -1;
    mp_load(r, n, rb);
    mp_load(s, n, sb);
    digest_num(c, e, digest, digest_n);
    cr_mp_mont(s, s, c->qrr, c->q, c->q0, n, t);
    mod_inv(s, s, c->q, c->q0, c->qrr, n);                  /* s^-1 в форме Монтгомери */
    cr_mp_mont(e, e, s, c->q, c->q0, n, t);                 /* u1 = e/s */
    cr_mp_mont(s, r, s, c->q, c->q0, n, t);                 /* u2 = r/s */
    mp_store(rb, e, n);
    mp_store(sb, s, n);
    pt_base(c, &a);
    pt_table(c, tg, &a);
    pt_table(c, tq, &p);
    a = tg[0];
    for (size_t i = 0; i < 2 * sz; i++) {
        if (i) for (int d = 0; d < 4; d++) pt_dbl(c, &a, &a);
        const unsigned sh = i & 1 ? 0 : 4, d1 = rb[i / 2] >> sh & 15, d2 = sb[i / 2] >> sh & 15;
        if (d1) pt_add(c, &a, &a, &tg[d1]);
        if (d2) pt_add(c, &a, &a, &tq[d2]);
    }
    if (!mp_or(a.z, n)) return -1;
    /* x(R) mod n == r <=> X == r*Z или X == (r+n)*Z, если r + n < p: обратное считать незачем. */
    for (int k = 0; k < 2; k++) {
        fmul(c, t, r, c->prr);
        fmul(c, t, t, a.z);
        if (!memcmp(t, a.x, sz)) return 0;
        if (mp_add(r, r, c->q, n) || !mp_sub(t, r, c->p, n)) break;
    }
    return -1;
}

size_t cr_ecdsa_der(const unsigned char *r, const unsigned char *s, size_t sz, unsigned char *out) {
    unsigned char *o = out + 2;
    for (int i = 0; i < 2; i++) {
        const unsigned char *v = i ? s : r;
        size_t n = sz;
        while (n > 1 && !*v) { v++; n--; }
        const unsigned pad = *v >> 7;
        *o++ = 2;
        *o++ = (unsigned char)(n + pad);
        if (pad) *o++ = 0;
        memcpy(o, v, n);
        o += n;
    }
    out[0] = 0x30;
    out[1] = (unsigned char)(o - out - 2);
    return (size_t)(o - out);
}
