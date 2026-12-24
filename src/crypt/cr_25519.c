/* X25519 (RFC 7748) и проверка Ed25519 (RFC 8032).
 *
 * Поле 2^255-19: пять слов по 51 биту, где есть умножение 64x64->128, иначе десять знаковых слов по 26 и 25 бит.
 * X25519 — лестница Монтгомери с маской вместо перехода: время не зависит от скаляра. Проверка подписи имеет
 * дело только с открытыми данными и ветвится по ним свободно. */
#include "cr_mp.h"

#ifdef CR_64
#define FE_N 5
typedef uint64_t fe[5];
#define M51 0x7ffffffffffffull

CR_INLINE void fe_carry(fe r, cr_u128 a, cr_u128 b, cr_u128 c, cr_u128 d, cr_u128 e) {
    b += (uint64_t)(a >> 51); c += (uint64_t)(b >> 51); d += (uint64_t)(c >> 51); e += (uint64_t)(d >> 51);
    uint64_t t = ((uint64_t)a & M51) + 19 * (uint64_t)(e >> 51);
    r[2] = (uint64_t)c & M51; r[3] = (uint64_t)d & M51; r[4] = (uint64_t)e & M51;
    r[0] = t & M51;
    r[1] = ((uint64_t)b & M51) + (t >> 51);
}
CR_NOINLINE static void fe_mul(fe r, const fe f, const fe g) {
    const uint64_t a = f[0], b = f[1], c = f[2], d = f[3], e = f[4], v = g[0], w = g[1], x = g[2], y = g[3], z = g[4];
    const uint64_t w1 = 19 * w, x1 = 19 * x, y1 = 19 * y, z1 = 19 * z;
#define P(i, j) ((cr_u128)(i) * (j))
    fe_carry(r, P(a, v) + P(b, z1) + P(c, y1) + P(d, x1) + P(e, w1),
                P(a, w) + P(b, v) + P(c, z1) + P(d, y1) + P(e, x1),
                P(a, x) + P(b, w) + P(c, v) + P(d, z1) + P(e, y1),
                P(a, y) + P(b, x) + P(c, w) + P(d, v) + P(e, z1),
                P(a, z) + P(b, y) + P(c, x) + P(d, w) + P(e, v));
}
CR_NOINLINE static void fe_sq1(fe r, const fe f) {
    const uint64_t a = f[0], b = f[1], c = f[2], d = f[3], e = f[4];
    const uint64_t a2 = 2 * a, b2 = 2 * b, e1 = 19 * e, d1 = 19 * d;
    fe_carry(r, P(a, a) + P(b2, e1) + P(2 * c, d1),
                P(a2, b) + P(2 * c, e1) + P(d, d1),
                P(a2, c) + P(b, b) + P(2 * d, e1),
                P(a2, d) + P(b2, c) + P(e, e1),
                P(a2, e) + P(b2, d) + P(c, c));
#undef P
}
/* 2p прибавляется, чтобы разность не ушла в минус: вычитаемое всегда меньше 2^52. */
CR_INLINE void fe_sub(fe r, const fe f, const fe g) {
    r[0] = f[0] + 0xfffffffffffdaull - g[0];
    for (int i = 1; i < 5; i++) r[i] = f[i] + 0xffffffffffffeull - g[i];
}
CR_NOINLINE static void fe_mul_small(fe r, const fe f, uint32_t k) {
    cr_u128 t[5];
    for (int i = 0; i < 5; i++) t[i] = (cr_u128)f[i] * k;
    fe_carry(r, t[0], t[1], t[2], t[3], t[4]);
}
CR_SMALL static void fe_from(fe r, const unsigned char s[32]) {
    const uint64_t a = cr_ld64(s), b = cr_ld64(s + 8), c = cr_ld64(s + 16), d = cr_ld64(s + 24);
    r[0] = a & M51; r[1] = (a >> 51 | b << 13) & M51; r[2] = (b >> 38 | c << 26) & M51;
    r[3] = (c >> 25 | d << 39) & M51; r[4] = (d >> 12) & M51;
}
CR_SMALL static void fe_to(unsigned char s[32], const fe f) {
    uint64_t t[5];
    memcpy(t, f, sizeof t);
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 4; i++) { t[i + 1] += t[i] >> 51; t[i] &= M51; }
        t[0] += 19 * (t[4] >> 51); t[4] &= M51;
    }
    /* Теперь t < 2^255 + малое; вычесть p, если t >= p: прибавка 19 переносится через бит 255. */
    uint64_t q = (t[0] + 19) >> 51;
    for (int i = 1; i < 5; i++) q = (t[i] + q) >> 51;
    t[0] += 19 * q;
    for (int i = 0; i < 4; i++) { t[i + 1] += t[i] >> 51; t[i] &= M51; }
    t[4] &= M51;
    cr_st64(s, t[0] | t[1] << 51);
    cr_st64(s + 8, t[1] >> 13 | t[2] << 38);
    cr_st64(s + 16, t[2] >> 26 | t[3] << 25);
    cr_st64(s + 24, t[3] >> 39 | t[4] << 12);
}
#else
#define FE_N 10
typedef int32_t fe[10];
/* Слово i весит 2^ceil(25.5*i): чётные — 26 бит, нечётные — 25. Перенос с округлением держит слова вокруг нуля,
 * поэтому сумма и разность двух приведённых значений — законный вход умножения. */
CR_NOINLINE static void fe_carry(fe r, int64_t h[10]) {
#define C(i, j, b, k) do { const int64_t c_ = (h[i] + ((int64_t)1 << ((b) - 1))) >> (b); h[j] += c_ * (k); h[i] -= c_ * ((int64_t)1 << (b)); } while (0)
    C(0, 1, 26, 1); C(4, 5, 26, 1); C(1, 2, 25, 1); C(5, 6, 25, 1); C(2, 3, 26, 1); C(6, 7, 26, 1);
    C(3, 4, 25, 1); C(7, 8, 25, 1); C(4, 5, 26, 1); C(8, 9, 26, 1); C(9, 0, 25, 19); C(0, 1, 26, 1);
#undef C
    CR_UNROLL
    for (int i = 0; i < 10; i++) r[i] = (int32_t)h[i];
}
/* Сумма f[i]*g[-i], i = 0..9. */
CR_INLINE int64_t dot10(const int32_t *f, const int32_t *g) {
#if defined(__mips__) && !defined(__mips16)
    /* Пара HI:LO одна, и компилятор, перемешивая столбцы, гоняет её через память чаще, чем складывает:
     * цепочка madd записана руками. */
    int32_t lo, hi, a, b;
#define D(op, i) "lw %2," #i "*4(%4)\n\tlw %3,-" #i "*4(%5)\n\t" op " %2,%3\n\t"
    __asm__(".set push\n\t.set reorder\n\t"
            D("mult", 0) D("madd", 1) D("madd", 2) D("madd", 3) D("madd", 4)
            D("madd", 5) D("madd", 6) D("madd", 7) D("madd", 8) D("madd", 9)
            "mflo %0\n\tmfhi %1\n\t.set pop"
            : "=&r"(lo), "=&r"(hi), "=&r"(a), "=&r"(b)
            : "r"(f), "r"(g), "m"(*(const int32_t (*)[10])f), "m"(*(const int32_t (*)[10])(g - 9)) : "hi", "lo");
#undef D
    return (int64_t)((uint64_t)(uint32_t)hi << 32 | (uint32_t)lo);
#else
    int64_t s = 0;
    CR_UNROLL
    for (int i = 0; i < 10; i++) s += (int64_t)f[i] * g[-i];
    return s;
#endif
}
CR_NOINLINE static void fe_mul(fe r, const fe f, const fe g) {
    int32_t x[20], f2[10];                  /* x: 19*g, затем g — столбец читается подряд */
    int64_t h[10];
    for (int i = 0; i < 10; i++) { x[i] = 19 * g[i]; x[i + 10] = g[i]; f2[i] = f[i] * (1 + (i & 1)); }
    /* Чётный столбец: два нечётных слова (2^25.5, дважды округлённое вверх) дают двойное произведение. */
    for (int k = 0; k < 10; k += 2) { h[k] = dot10(f2, x + 10 + k); h[k + 1] = dot10(f, x + 11 + k); }
    fe_carry(r, h);
}
#ifdef __mips__
CR_INLINE void fe_sq1(fe r, const fe f) { fe_mul(r, f, f); }
#else
CR_NOINLINE static void fe_sq1(fe r, const fe f) {
    int32_t d[10], n[10];
    int64_t h[10];
    CR_UNROLL
    for (int i = 0; i < 10; i++) { d[i] = 2 * f[i]; n[i] = 19 * f[i]; }
    CR_UNROLL
    for (int k = 0; k < 10; k++) {
        int64_t s = 0;
        CR_UNROLL
        for (int i = 0; i < 10; i++) {
            const int j = i <= k ? k - i : k + 10 - i;
            if (j < i) continue;
            /* i < j — пара встречается дважды; оба нечётные — ещё вдвое. */
            const int32_t a = i < j ? d[i] : f[i];
            const int32_t b = i <= k ? ((i & j & 1) ? d[j] : f[j]) : n[j];
            s += (int64_t)((i > k && (i & j & 1)) ? 2 * a : a) * b;
        }
        h[k] = s;
    }
    fe_carry(r, h);
}
#endif
CR_NOINLINE static void fe_sub(fe r, const fe f, const fe g) { for (int i = 0; i < 10; i++) r[i] = f[i] - g[i]; }
CR_NOINLINE static void fe_mul_small(fe r, const fe f, uint32_t k) {
    int64_t h[10];
    for (int i = 0; i < 10; i++) h[i] = (int64_t)f[i] * (int32_t)k;
    fe_carry(r, h);
}
CR_SMALL static void fe_from(fe r, const unsigned char s[32]) {
    /* Смещения слов: 0, 26, 51, 77, 102, 128, 153, 179, 204, 230. Перенос приводит слова к границам fe_mul:
     * без него удвоенная константа (ge_cache) переполняла бы 19*g. */
    int64_t h[10];
    for (int i = 0; i < 10; i++) {
        const unsigned at = (51u * (unsigned)i + 1) / 2, by = at / 8 < 28 ? at / 8 : 28;
        h[i] = cr_ld32(s + by) >> (at - 8 * by) & ((1u << (26 - (i & 1))) - 1);
    }
    fe_carry(r, h);
}
CR_SMALL static void fe_to(unsigned char s[32], const fe f) {
    int32_t h[10], q = (19 * f[9] + (1 << 24)) >> 25;
    memcpy(h, f, sizeof h);
    for (int i = 0; i < 10; i++) q = (h[i] + q) >> (26 - (i & 1));
    h[0] += 19 * q;                         /* q = floor(h/p): ноль или +-1 */
    for (int i = 0; i < 10; i++) {
        const int b = 26 - (i & 1);
        const int32_t c = h[i] >> b;
        if (i < 9) h[i + 1] += c;
        h[i] -= c * (1 << b);
    }
    uint64_t acc = 0;
    unsigned have = 0, at = 0;
    for (int i = 0; i < 10; i++) {
        acc |= (uint64_t)(uint32_t)h[i] << have;
        have += 26u - (i & 1);
        while (have >= 8 && at < 32) { s[at++] = (unsigned char)acc; acc >>= 8; have -= 8; }
    }
    if (at < 32) s[at] = (unsigned char)acc;
}
#endif

#ifdef CR_64
CR_INLINE
#else
CR_NOINLINE static                          /* десять слов — длиннее самого вызова */
#endif
void fe_add(fe r, const fe f, const fe g) { for (int i = 0; i < FE_N; i++) r[i] = f[i] + g[i]; }
CR_INLINE void fe_copy(fe r, const fe f) { memcpy(r, f, sizeof(fe)); }
CR_INLINE void fe_set(fe r, int v) { memset(r, 0, sizeof(fe)); r[0] = v; }
CR_NOINLINE static void fe_sqn(fe r, const fe f, int n) {
    fe_sq1(r, f);
    while (--n) fe_sq1(r, r);
}
/* z^(2^252 - 3) и, при inv, z^(p-2): общая цепочка до 2^250 - 1. */
CR_SMALL static void fe_pow(fe r, const fe z, int inv) {
    fe a, b, c;
    fe_sqn(a, z, 1);                        /* 2 */
    fe_sqn(b, a, 2); fe_mul(b, z, b);       /* 9 */
    fe_mul(a, a, b);                        /* 11 */
    fe_sqn(c, a, 1); fe_mul(b, b, c);       /* 2^5 - 1 */
    fe_sqn(c, b, 5); fe_mul(b, c, b);       /* 2^10 - 1 */
    fe_sqn(c, b, 10); fe_mul(c, c, b);      /* 2^20 - 1 */
    fe t;
    fe_sqn(t, c, 20); fe_mul(c, t, c);      /* 2^40 - 1 */
    fe_sqn(c, c, 10); fe_mul(b, c, b);      /* 2^50 - 1 */
    fe_sqn(c, b, 50); fe_mul(c, c, b);      /* 2^100 - 1 */
    fe_sqn(t, c, 100); fe_mul(c, t, c);     /* 2^200 - 1 */
    fe_sqn(c, c, 50); fe_mul(b, c, b);      /* 2^250 - 1 */
    if (inv) { fe_sqn(b, b, 5); fe_mul(r, b, a); }      /* 2^255 - 21 */
    else     { fe_sqn(b, b, 2); fe_mul(r, b, z); }      /* 2^252 - 3 */
    cr_wipe(a, sizeof a); cr_wipe(b, sizeof b); cr_wipe(c, sizeof c); cr_wipe(t, sizeof t);
}

/* ---- X25519 ----------------------------------------------------------------------------------- */

CR_INLINE void fe_cswap(fe a, fe b, uint32_t bit) {
    const uint32_t m32 = cr_hide32(0u - bit);
    for (int i = 0; i < FE_N; i++) {
#ifdef CR_64
        const uint64_t t = ((uint64_t)m32 << 32 | m32) & (a[i] ^ b[i]);
        a[i] ^= t; b[i] ^= t;
#else
        const int32_t t = (int32_t)(m32 & (uint32_t)(a[i] ^ b[i]));
        a[i] ^= t; b[i] ^= t;
#endif
    }
}

void cr_x25519(unsigned char out[32], const unsigned char scalar[32], const unsigned char point[32]) {
    struct { fe x1, x2, z2, x3, z3, a, b, c, d; unsigned char e[32]; } s;
    memcpy(s.e, scalar, 32);
    s.e[0] &= 248;
    s.e[31] = (unsigned char)((s.e[31] & 127) | 64);
    fe_from(s.x1, point);
    fe_set(s.x2, 1); fe_set(s.z2, 0); fe_copy(s.x3, s.x1); fe_set(s.z3, 1);
    uint32_t swap = 0;
    for (int i = 254; i >= 0; i--) {
        const uint32_t bit = (uint32_t)(s.e[i >> 3] >> (i & 7)) & 1;
        fe_cswap(s.x2, s.x3, swap ^ bit);
        fe_cswap(s.z2, s.z3, swap ^ bit);
        swap = bit;
        fe_add(s.a, s.x2, s.z2);
        fe_sub(s.b, s.x2, s.z2);
        fe_add(s.c, s.x3, s.z3);
        fe_sub(s.d, s.x3, s.z3);
        fe_mul(s.d, s.d, s.a);                  /* DA */
        fe_mul(s.c, s.c, s.b);                  /* CB */
        fe_sq1(s.a, s.a);                       /* AA */
        fe_sq1(s.b, s.b);                       /* BB */
        fe_add(s.x3, s.d, s.c);
        fe_sub(s.z3, s.d, s.c);
        fe_sq1(s.x3, s.x3);
        fe_sq1(s.z3, s.z3);
        fe_mul(s.z3, s.z3, s.x1);
        fe_mul(s.x2, s.a, s.b);
        fe_sub(s.a, s.a, s.b);                  /* E */
        fe_mul_small(s.c, s.a, 121666);         /* BB + 121666*E = AA + 121665*E */
        fe_add(s.c, s.c, s.b);
        fe_mul(s.z2, s.a, s.c);
    }
    fe_cswap(s.x2, s.x3, swap);
    fe_cswap(s.z2, s.z3, swap);
    fe_pow(s.z2, s.z2, 1);
    fe_mul(s.x2, s.x2, s.z2);
    fe_to(out, s.x2);
    cr_wipe(&s, sizeof s);
}

void cr_x25519_base(unsigned char out[32], const unsigned char scalar[32]) {
    static const unsigned char nine[32] = { 9 };
    cr_x25519(out, scalar, nine);
}

/* ---- Ed25519: проверка ------------------------------------------------------------------------- */

struct ge { fe x, y, z, t; };                   /* x = X/Z, y = Y/Z, T = XY/Z */
struct ge_c { fe yx, ym, z2, td; };             /* Y+X, Y-X, 2Z, 2dT */

static const unsigned char ED_D[32] = {
    0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
    0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52 };
static const unsigned char ED_I[32] = {         /* sqrt(-1) */
    0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18, 0x43, 0x2f,
    0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f, 0x80, 0x24, 0x83, 0x2b };
static const unsigned char ED_B[32] = {         /* базовая точка: y = 4/5, знак x — ноль */
    0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66 };

CR_SMALL static int fe_eq(const fe a, const fe b) {
    unsigned char x[32], y[32];
    fe_to(x, a);
    fe_to(y, b);
    return !memcmp(x, y, 32);
}
/* 0 — точка разобрана. Неканоническая запись (y >= p, «минус ноль») — отказ. */
CR_SMALL static int ge_from(struct ge *p, const unsigned char s[32]) {
    fe u, v, a, b;
    unsigned char c[32];
    fe_from(p->y, s);
    fe_to(c, p->y);
    c[31] |= s[31] & 128;
    if (memcmp(c, s, 32)) return -1;
    fe_set(p->z, 1);
    fe_from(a, ED_D);
    fe_sq1(u, p->y);
    fe_mul(v, u, a);
    fe_sub(u, u, p->z);                         /* y^2 - 1 */
    fe_add(v, v, p->z);                         /* d y^2 + 1 */
    /* x = u v^3 (u v^7)^((p-5)/8) */
    fe_sq1(a, v); fe_mul(a, a, v);              /* v^3 */
    fe_sq1(b, a); fe_mul(b, b, v); fe_mul(b, b, u);
    fe_pow(b, b, 0);
    fe_mul(b, b, a); fe_mul(p->x, b, u);
    fe_sq1(a, p->x); fe_mul(a, a, v);
    if (!fe_eq(a, u)) {
        fe_add(b, a, u);                        /* v x^2 = -u: умножить на sqrt(-1) */
        fe_mul_small(b, b, 1);
        fe_set(a, 0);
        if (!fe_eq(a, b)) return -1;
        fe_from(a, ED_I);
        fe_mul(p->x, p->x, a);
    }
    fe_to(c, p->x);
    unsigned nz = 0;
    for (int i = 0; i < 32; i++) nz |= c[i];
    if (!nz && (s[31] & 128)) return -1;
    if ((c[0] & 1) != s[31] >> 7) { fe_set(b, 0); fe_sub(p->x, b, p->x); fe_mul(p->x, p->x, p->z); }
    fe_mul(p->t, p->x, p->y);
    return 0;
}
CR_SMALL static void ge_cache(struct ge_c *r, const struct ge *p) {
    fe d;
    fe_from(d, ED_D);
    fe_add(d, d, d);
    fe_add(r->yx, p->y, p->x);
    fe_sub(r->ym, p->y, p->x);
    fe_add(r->z2, p->z, p->z);
    fe_mul(r->td, p->t, d);
}
CR_NOINLINE static void ge_add(struct ge *r, const struct ge *p, const struct ge_c *q, int neg) {
    fe a, b, c, d, e, f, g, h;
    fe_sub(a, p->y, p->x); fe_mul(a, a, neg ? q->yx : q->ym);
    fe_add(b, p->y, p->x); fe_mul(b, b, neg ? q->ym : q->yx);
    fe_mul(c, p->t, q->td);
    fe_mul(d, p->z, q->z2);
    fe_sub(e, b, a);
    fe_add(h, b, a);
    if (neg) { fe_add(f, d, c); fe_sub(g, d, c); }
    else     { fe_sub(f, d, c); fe_add(g, d, c); }
    fe_mul(r->x, e, f); fe_mul(r->y, g, h); fe_mul(r->t, e, h); fe_mul(r->z, f, g);
}
CR_NOINLINE static void ge_dbl(struct ge *r, const struct ge *p, int need_t) {
    fe a, b, c, e, f, g, h;
    fe_sq1(a, p->x);
    fe_sq1(b, p->y);
    fe_sq1(c, p->z); fe_mul_small(c, c, 2);
    fe_add(e, p->x, p->y); fe_sq1(e, e);
    fe_add(h, a, b);
    fe_sub(e, h, e);
    fe_sub(g, a, b);
    fe_add(f, c, g);
    fe_mul(r->x, e, f); fe_mul(r->y, g, h); fe_mul(r->z, f, g);
    if (need_t) fe_mul(r->t, e, h);
}

/* Знаковая запись со скользящим окном: нечётные цифры до +-15, между ними не меньше четырёх нулей. */
CR_SMALL static void slide(signed char r[256], const unsigned char a[32]) {
    for (int i = 0; i < 256; i++) r[i] = (signed char)(a[i >> 3] >> (i & 7) & 1);
    for (int i = 0; i < 256; i++) {
        if (!r[i]) continue;
        for (int b = 1; b <= 6 && i + b < 256; b++) {
            if (!r[i + b]) continue;
            const int v = r[i + b] * (1 << b);
            if (r[i] + v <= 15) { r[i] = (signed char)(r[i] + v); r[i + b] = 0; }
            else if (r[i] - v >= -15) {
                r[i] = (signed char)(r[i] - v);
                for (int k = i + b; k < 256; k++) { if (!r[k]) { r[k] = 1; break; } r[k] = 0; }
            } else break;
        }
    }
}
CR_SMALL static void odd_multiples(struct ge_c t[8], const struct ge *p) {      /* p, 3p, ..., 15p */
    struct ge d, s = *p;
    struct ge_c c;
    ge_dbl(&d, p, 1);
    ge_cache(&c, &d);
    ge_cache(&t[0], p);
    for (int i = 1; i < 8; i++) { ge_add(&s, &s, &c, 0); ge_cache(&t[i], &s); }
}

#define NL (256 / MPW_BITS)
static const mpw ORD_L[NL] = { MPW(0x5812631a5cf5d3ed), MPW(0x14def9dea2f79cd6), MPW(0x0000000000000000), MPW(0x1000000000000000) };
static const mpw ORD_RR[NL] = { MPW(0xa40611e3449c0f01), MPW(0xd00e1ba768859347), MPW(0xceec73d217f5be65), MPW(0x0399411b7c309a3d) };
#define ORD_L0 ((mpw)0xd2b51da312547e1bull)

CR_SMALL static void rev(unsigned char o[32], const unsigned char *a) { for (int i = 0; i < 32; i++) o[i] = a[31 - i]; }
/* 64 байта little-endian по модулю порядка L. */
CR_SMALL static void sc_reduce(unsigned char out[32], const unsigned char h[64]) {
    mpw lo[NL], hi[NL], t[NL + 1];
    const mpw one[NL] = { 1 };
    unsigned char b[32];
    rev(b, h); mp_load(lo, NL, b);
    rev(b, h + 32); mp_load(hi, NL, b);
    cr_mp_mont(hi, hi, ORD_RR, ORD_L, ORD_L0, NL, t);          /* hi * 2^256 */
    cr_mp_mont(lo, lo, ORD_RR, ORD_L, ORD_L0, NL, t);
    cr_mp_mont(lo, lo, one, ORD_L, ORD_L0, NL, t);
    mp_modadd(lo, lo, hi, ORD_L, NL, t);
    mp_store(b, lo, NL);
    rev(out, b);
}

CR_SMALL int cr_ed25519_verify(const unsigned char pk[32], const unsigned char *msg, size_t n, const unsigned char sig[64]) {
    struct ge a, b, r;
    struct ge_c ta[8], tb[8];
    unsigned char h[64], hr[32], be[32];
    signed char sa[256], sb[256];
    mpw s[NL], d[NL];
    if (ge_from(&a, pk)) return -2;
    rev(be, sig + 32);
    mp_load(s, NL, be);
    if (!mp_sub(d, s, ORD_L, NL)) return -1;                /* S >= L: вторая запись той же подписи */
    struct cr_hash c;
    cr_hash_init(&c, CR_SHA512);
    cr_hash_update(&c, sig, 32);
    cr_hash_update(&c, pk, 32);
    cr_hash_update(&c, msg, n);
    cr_hash_final(&c, h);
    sc_reduce(hr, h);
    ge_from(&b, ED_B);
    odd_multiples(ta, &a);
    odd_multiples(tb, &b);
    slide(sa, hr);
    slide(sb, sig + 32);
    /* R = S*B - h*A */
    fe_set(r.x, 0); fe_set(r.y, 1); fe_set(r.z, 1); fe_set(r.t, 0);
    int i = 255;
    while (i >= 0 && !sa[i] && !sb[i]) i--;
    for (; i >= 0; i--) {
        ge_dbl(&r, &r, sa[i] || sb[i]);
        if (sa[i]) ge_add(&r, &r, &ta[(sa[i] < 0 ? -sa[i] : sa[i]) / 2], sa[i] > 0);
        if (sb[i]) ge_add(&r, &r, &tb[(sb[i] < 0 ? -sb[i] : sb[i]) / 2], sb[i] < 0);
    }
    fe zi;
    unsigned char o[32], x[32];
    fe_pow(zi, r.z, 1);
    fe_mul(r.x, r.x, zi);
    fe_mul(r.y, r.y, zi);
    fe_to(o, r.y);
    fe_to(x, r.x);
    o[31] = (unsigned char)(o[31] | x[0] << 7);
    return memcmp(o, sig, 32) ? -1 : 0;
}
