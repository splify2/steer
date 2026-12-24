/* ML-KEM-768 (FIPS 203).
 *
 * Коэффициенты — знаковые 16-битные в форме Монтгомери по 2^16, как в эталонной реализации. Деления на q нет
 * нигде: сжатие считает частное умножением — у деления время зависит от делимого, а делимое секретно
 * (KyberSlash). Матрица A не хранится, а порождается по строке: стек — пять-шесть килобайт. */
#include "cr.h"

#define Q 3329
#define N 256
#define K 3

typedef struct { int16_t c[N]; } poly;

static const int16_t ZETA[128] = {                          /* 17^bitrev7(i) * 2^16 mod q */
    -1044, -758, -359, -1517, 1493, 1422, 287, 202, -171, 622, 1577, 182, 962, -1202, -1474, 1468,
    573, -1325, 264, 383, -829, 1458, -1602, -130, -681, 1017, 732, 608, -1542, 411, -205, -1571,
    1223, 652, -552, 1015, -1293, 1491, -282, -1544, 516, -8, -320, -666, -1618, -1162, 126, 1469,
    -853, -90, -271, 830, 107, -1421, -247, -951, -398, 961, -1508, -725, 448, -1065, 677, -1275,
    -1103, 430, 555, 843, -1251, 871, 1550, 105, 422, 587, 177, -235, -291, -460, 1574, 1653,
    -246, 778, 1159, -147, -777, 1483, -602, 1119, -1590, 644, -872, 349, 418, 329, -156, -75,
    817, 1097, 603, 610, 1322, -1285, -1465, 384, -1215, -136, 1218, -1335, -874, 220, -1187, -1659,
    -1185, -1530, -1278, 794, -1510, -854, -870, 478, -108, -308, 996, 991, 958, -1460, 1522, 1628,
};

/* a*2^-16 mod q, |ответ| < q при |a| < q*2^15. */
CR_INLINE int16_t mred(int32_t a) {
    const int16_t t = (int16_t)((uint16_t)a * 62209u);      /* q^-1 mod 2^16 */
    return (int16_t)((a - (int32_t)t * Q) >> 16);
}
CR_INLINE int16_t fqmul(int16_t a, int16_t b) { return mred((int32_t)a * b); }
CR_INLINE int16_t bred(int16_t a) {                          /* в (-q, q) */
    return (int16_t)(a - (int16_t)(((int32_t)20159 * a + (1 << 25)) >> 26) * Q);
}
CR_INLINE uint16_t canon(int16_t a) {                        /* |a| < q -> [0, q) */
    return (uint16_t)(a + (int16_t)((a >> 15) & Q));
}

CR_NOINLINE CR_LOOPS static void ntt(poly *p) {
    int16_t *r = p->c;
    unsigned k = 1;
    for (unsigned len = 128; len >= 2; len >>= 1)
        for (unsigned s = 0; s < N; s += 2 * len) {
            const int16_t z = ZETA[k++];
            for (unsigned j = s; j < s + len; j++) {
                const int16_t t = fqmul(z, r[j + len]);
                r[j + len] = (int16_t)(r[j] - t);
                r[j] = (int16_t)(r[j] + t);
            }
        }
    for (unsigned j = 0; j < N; j++) r[j] = bred(r[j]);
}
/* Обратное преобразование; множитель 2^16 от basemul снимается здесь же. */
CR_NOINLINE CR_LOOPS static void intt(poly *p) {
    int16_t *r = p->c;
    unsigned k = 127;
    for (unsigned len = 2; len <= 128; len <<= 1)
        for (unsigned s = 0; s < N; s += 2 * len) {
            const int16_t z = ZETA[k--];
            for (unsigned j = s; j < s + len; j++) {
                const int16_t t = r[j];
                r[j] = bred((int16_t)(t + r[j + len]));
                r[j + len] = fqmul(z, (int16_t)(r[j + len] - t));
            }
        }
    for (unsigned j = 0; j < N; j++) r[j] = fqmul(r[j], 1441);      /* 2^32/128 mod q */
}
/* r += a*b в области NTT; |r| остаётся меньше 2^15 при трёх слагаемых. */
CR_NOINLINE CR_LOOPS static void mulacc(poly *r, const poly *a, const poly *b) {
    for (unsigned i = 0; i < N / 4; i++) {
        const int16_t z = ZETA[64 + i], *x = a->c + 4 * i, *y = b->c + 4 * i;
        int16_t *o = r->c + 4 * i;
        for (unsigned h = 0; h < 4; h += 2) {
            const int16_t t = fqmul(x[h + 1], y[h + 1]);
            o[h] = (int16_t)(o[h] + mred((int32_t)x[h] * y[h] + (int32_t)t * (h ? -z : z)));
            o[h + 1] = (int16_t)(o[h + 1] + mred((int32_t)x[h] * y[h + 1] + (int32_t)x[h + 1] * y[h]));
        }
    }
}

/* Отбор 12-битных чисел меньше q из блока; n — сколько уже набрано. */
static unsigned take(poly *p, unsigned n, const unsigned char b[CR_SHAKE128_RATE]) {
    for (unsigned i = 0; i < CR_SHAKE128_RATE && n < N; i += 3) {
        const unsigned u = b[i] | (b[i + 1] & 15u) << 8, v = b[i + 1] >> 4 | (unsigned)b[i + 2] << 4;
        if (u < Q) p->c[n++] = (int16_t)u;
        if (v < Q && n < N) p->c[n++] = (int16_t)v;
    }
    return n;
}
/* Клетка матрицы: SHAKE128(rho || x || y) (rho открытое). */
CR_NOINLINE static void sample(poly *p, const unsigned char rho[32], unsigned char x, unsigned char y) {
    struct cr_keccak k;
    unsigned char b[CR_SHAKE128_RATE];
    const unsigned char at[2] = { x, y };
    cr_keccak_init(&k, CR_SHAKE128_RATE);
    cr_keccak_absorb(&k, rho, 32);
    cr_keccak_absorb(&k, at, 2);
    cr_keccak_pad(&k, 0x1f);
    for (unsigned n = 0; n < N;) {
        cr_keccak_squeeze(&k, b, sizeof b);
        n = take(p, n, b);
    }
}
/* Шум eta = 2 из 128 байт: разность двух сумм по два бита. */
CR_NOINLINE static void cbd2(poly *p, const unsigned char b[128]) {
    for (unsigned i = 0; i < 32; i++) {
        const uint32_t t = cr_ld32(b + 4 * i), d = (t & 0x55555555u) + (t >> 1 & 0x55555555u);
        for (unsigned j = 0; j < 8; j++)
            p->c[8 * i + j] = (int16_t)((int)(d >> (4 * j) & 3) - (int)(d >> (4 * j + 2) & 3));
    }
}
#if defined(__x86_64__)
/* Четыре губки с общим 32-байтным началом и своим хвостом tail[i] (tail_n байт). */
static void x4_init(uint64_t q[100], const unsigned char seed[32], const uint32_t tail[4], unsigned tail_n, unsigned rate) {
    memset(q, 0, 100 * sizeof *q);
    for (unsigned l = 0; l < 4; l++) {
        for (unsigned i = 0; i < 4; i++) q[4 * i + l] = cr_ld64(seed + 8 * i);
        q[16 + l] = tail[l] | (uint64_t)0x1f << (8 * tail_n);
        q[4 * (rate / 8 - 1) + l] ^= 0x8000000000000000ull;
    }
}
static void x4_get(unsigned char *b, const uint64_t q[100], unsigned lane, unsigned n) {
    for (unsigned i = 0; i < n / 8; i++) cr_st64(b + 8 * i, q[4 * i + lane]);
}
#endif
/* Строка матрицы (при by_col — столбец): K клеток. */
static void sample_row(poly p[K], const unsigned char rho[32], unsigned i, int by_col) {
#if defined(__x86_64__)
    if (cr_cpu() & CR_CPU_AVX2) {
        uint64_t q[100];
        unsigned char b[CR_SHAKE128_RATE];
        uint32_t tail[4] = { 0 };
        unsigned n[K] = { 0 };
        for (unsigned j = 0; j < K; j++) tail[j] = by_col ? i | j << 8 : j | i << 8;
        x4_init(q, rho, tail, 2, CR_SHAKE128_RATE);
        while (n[0] < N || n[1] < N || n[2] < N) {
            cr_keccak_x4(q);
            for (unsigned j = 0; j < K; j++) { x4_get(b, q, j, sizeof b); n[j] = take(&p[j], n[j], b); }
        }
        return;
    }
#endif
    for (unsigned j = 0; j < K; j++) sample(&p[j], rho, (unsigned char)(by_col ? i : j), (unsigned char)(by_col ? j : i));
}
/* cnt (не больше четырёх) многочленов шума с номерами от nonce. */
static void noise(poly *p, unsigned cnt, const unsigned char seed[32], unsigned nonce) {
    unsigned char b[128];
#if defined(__x86_64__)
    if (cr_cpu() & CR_CPU_AVX2) {
        uint64_t q[100];
        const uint32_t tail[4] = { nonce, nonce + 1, nonce + 2, nonce + 3 };
        x4_init(q, seed, tail, 1, CR_SHAKE256_RATE);
        cr_keccak_x4(q);
        for (unsigned j = 0; j < cnt; j++) { x4_get(b, q, j, sizeof b); cbd2(&p[j], b); }
        cr_wipe(q, sizeof q);
    } else
#endif
    for (unsigned j = 0; j < cnt; j++) {
        const unsigned char at = (unsigned char)(nonce + j);
        cr_shake256(b, sizeof b, seed, 32, &at, 1);
        cbd2(&p[j], b);
    }
    cr_wipe(b, sizeof b);
}

static void pack12(unsigned char *o, const poly *p) {
    for (unsigned i = 0; i < N; i += 2, o += 3) {
        const uint16_t a = canon(p->c[i]), b = canon(p->c[i + 1]);
        o[0] = (unsigned char)a; o[1] = (unsigned char)(a >> 8 | b << 4); o[2] = (unsigned char)(b >> 4);
    }
}
/* Возвращает не ноль, если есть коэффициент не меньше q. */
static unsigned unpack12(poly *p, const unsigned char *b) {
    unsigned bad = 0;
    for (unsigned i = 0; i < N; i += 2, b += 3) {
        const unsigned u = b[0] | (b[1] & 15u) << 8, v = b[1] >> 4 | (unsigned)b[2] << 4;
        bad |= (Q - 1 - u) | (Q - 1 - v);
        p->c[i] = (int16_t)u; p->c[i + 1] = (int16_t)v;
    }
    return bad >> 31;
}
/* round(2^d/q * x) mod 2^d. floor((2^d*x + 1664)/3329) умножением на 2^36/q: точно для всех x < q, d <= 10. */
CR_INLINE uint32_t compress(int16_t a, unsigned d) {
    return (uint32_t)((((uint64_t)canon(a) << d) + 1664) * 20642679u >> 36) & ((1u << d) - 1);
}
static void pack10(unsigned char *o, const poly *p) {
    for (unsigned i = 0; i < N; i += 4, o += 5) {
        const uint64_t v = compress(p->c[i], 10) | (uint64_t)compress(p->c[i + 1], 10) << 10 |
                           (uint64_t)compress(p->c[i + 2], 10) << 20 | (uint64_t)compress(p->c[i + 3], 10) << 30;
        for (unsigned j = 0; j < 5; j++) o[j] = (unsigned char)(v >> (8 * j));
    }
}
static void pack4(unsigned char *o, const poly *p) {
    for (unsigned i = 0; i < N; i += 2) *o++ = (unsigned char)(compress(p->c[i], 4) | compress(p->c[i + 1], 4) << 4);
}

/* K-PKE.Encrypt; ek уже проверен. */
CR_NOINLINE static void pke_enc(unsigned char ct[1088], const unsigned char ek[1184], const unsigned char m[32],
                                const unsigned char r[32]) {
    struct { poly y[K], a[K], e[K + 1], u, v; } w;
    const unsigned char *rho = ek + 384 * K;
    noise(w.y, K, r, 0);
    noise(w.e, K + 1, r, K);                                /* e1 — три, e2 — последний */
    for (unsigned i = 0; i < K; i++) ntt(&w.y[i]);
    memset(&w.v, 0, sizeof w.v);
    for (unsigned i = 0; i < K; i++) {
        memset(&w.u, 0, sizeof w.u);
        sample_row(w.a, rho, i, 1);
        for (unsigned j = 0; j < K; j++) mulacc(&w.u, &w.a[j], &w.y[j]);
        intt(&w.u);
        for (unsigned j = 0; j < N; j++) w.u.c[j] = bred((int16_t)(w.u.c[j] + w.e[i].c[j]));
        pack10(ct + 320 * i, &w.u);
        unpack12(w.a, ek + 384 * i);
        mulacc(&w.v, w.a, &w.y[i]);
    }
    intt(&w.v);
    for (unsigned j = 0; j < N; j++) {
        const int16_t bit = (int16_t)-(int16_t)cr_hide32(m[j / 8] >> (j & 7) & 1u);
        w.v.c[j] = bred((int16_t)(w.v.c[j] + w.e[K].c[j] + (bit & ((Q + 1) / 2))));
    }
    pack4(ct + 320 * K, &w.v);
    cr_wipe(&w, sizeof w);
}

int cr_mlkem768_keygen(unsigned char ek[1184], unsigned char dk[2400], const unsigned char seed[64]) {
    struct { poly s[K], e[K], a[K], t; unsigned char g[64]; } w;
    const unsigned char k = K;
    cr_sha3(CR_SHA3_512_RATE, w.g, 64, seed, 32, &k, 1);
    CR_PUBLIC(w.g, 32);                                     /* rho уходит в открытый ключ */
    noise(w.s, K, w.g + 32, 0);
    noise(w.e, K, w.g + 32, K);
    for (unsigned i = 0; i < K; i++) { ntt(&w.s[i]); ntt(&w.e[i]); }
    for (unsigned i = 0; i < K; i++) {
        memset(&w.t, 0, sizeof w.t);
        sample_row(w.a, w.g, i, 0);
        for (unsigned j = 0; j < K; j++) mulacc(&w.t, &w.a[j], &w.s[j]);
        for (unsigned j = 0; j < N; j++) w.t.c[j] = bred((int16_t)(fqmul(bred(w.t.c[j]), 1353) + w.e[i].c[j]));  /* 2^32 mod q */
        pack12(ek + 384 * i, &w.t);
        pack12(dk + 384 * i, &w.s[i]);
    }
    memcpy(ek + 384 * K, w.g, 32);
    memcpy(dk + 384 * K, ek, 1184);
    cr_sha3(CR_SHA3_256_RATE, dk + 2336, 32, ek, 1184, NULL, 0);
    memcpy(dk + 2368, seed + 32, 32);
    cr_wipe(&w, sizeof w);
    return 0;
}

int cr_mlkem768_ek_check(const unsigned char ek[1184]) {
    poly p;
    unsigned bad = 0;
    for (unsigned i = 0; i < K; i++) bad |= unpack12(&p, ek + 384 * i);
    return bad ? -1 : 0;
}

int cr_mlkem768_encaps(unsigned char ct[1088], unsigned char ss[32], const unsigned char ek[1184], const unsigned char m[32]) {
    unsigned char g[64], h[32];
    cr_sha3(CR_SHA3_256_RATE, h, 32, ek, 1184, NULL, 0);
    cr_sha3(CR_SHA3_512_RATE, g, 64, m, 32, h, 32);
    pke_enc(ct, ek, m, g + 32);
    memcpy(ss, g, 32);
    cr_wipe(g, sizeof g);
    return 0;
}

int cr_mlkem768_decaps(unsigned char ss[32], const unsigned char dk[2400], const unsigned char ct[1088]) {
    struct { poly v, u, s; unsigned char m[32], g[64], k[32], c[1088]; } w;
    const unsigned char *ek = dk + 384 * K, *h = dk + 2336, *z = dk + 2368;
    cr_sha3(CR_SHA3_256_RATE, w.k, 32, ek, 1184, NULL, 0);
    if (cr_verdict(cr_diff(w.k, h, 32))) return -1;
    memset(&w.v, 0, sizeof w.v);
    for (unsigned i = 0; i < K; i++) {
        const unsigned char *b = ct + 320 * i;
        for (unsigned j = 0; j < N; j += 4, b += 5) {
            const uint64_t v = cr_ld32(b) | (uint64_t)b[4] << 32;
            for (unsigned l = 0; l < 4; l++) w.u.c[j + l] = (int16_t)(((uint32_t)(v >> (10 * l) & 1023) * Q + 512) >> 10);
        }
        ntt(&w.u);
        unpack12(&w.s, dk + 384 * i);
        mulacc(&w.v, &w.s, &w.u);
    }
    intt(&w.v);
    memset(w.m, 0, 32);
    for (unsigned j = 0; j < N; j++) {
        const unsigned c = ct[320 * K + j / 2] >> (j & 1 ? 4 : 0) & 15;
        const int16_t d = bred((int16_t)((int16_t)((c * Q + 8) >> 4) - w.v.c[j]));
        w.m[j / 8] = (unsigned char)(w.m[j / 8] | compress(d, 1) << (j & 7));
    }
    cr_sha3(CR_SHA3_512_RATE, w.g, 64, w.m, 32, h, 32);
    cr_shake256(w.k, 32, z, 32, ct, 1088);                  /* неявный отказ: ответ, который знаем только мы */
    pke_enc(w.c, ek, w.m, w.g + 32);
    const unsigned char bad = (unsigned char)(0u - cr_diff(w.c, ct, 1088));
    for (unsigned i = 0; i < 32; i++) ss[i] = (unsigned char)(w.g[i] ^ (bad & (w.g[i] ^ w.k[i])));
    cr_wipe(&w, sizeof w);
    return 0;
}
