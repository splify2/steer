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
 * поэтому сумма и разность двух приведённых значений — законный вход умножения.
 *
 * Столбцы произведения — суммы 64-битных произведений со знаком; перенос идёт цепочкой 0 -> 1 -> ... -> 9 -> 0 -> 1
 * и встроен в умножение: слово результата после переноса — 32 бита, и держать его в 64 незачем (на MIPS без флага
 * переноса каждое 64-битное сложение — четыре команды). На выходе |r0| <= 2^25, |r1| <= 2^24 + 2^17, прочие — в
 * своих 26 и 25 битах. */
#define FE_C(i, h) do { \
        const int b_ = 26 - ((i) & 1); \
        const int64_t t_ = (h) + c; \
        c = (t_ + ((int64_t)1 << (b_ - 1))) >> b_; \
        r[i] = (int32_t)((uint32_t)t_ - ((uint32_t)c << b_)); \
    } while (0)
#define FE_WRAP() do { \
        const int64_t t_ = (int64_t)r[0] + c * 19; \
        const int32_t k_ = (int32_t)((t_ + (1 << 25)) >> 26); \
        r[0] = (int32_t)((uint32_t)t_ - ((uint32_t)k_ << 26)); \
        r[1] += k_; \
    } while (0)

#if defined(__mips__) && !defined(__mips16) && !defined(CR_FE_PORTABLE)
/* Пара HI:LO одна, и компилятор, перемешивая столбцы, гоняет её через память чаще, чем складывает: цепочки madd
 * записаны руками. Операнды читаются за две команды до умножения: у 24K данные загрузки готовы через такт. */
#define FE_HL(lo, hi) ((int64_t)((uint64_t)(uint32_t)(hi) << 32 | (uint32_t)(lo)))
CR_INLINE int64_t dot10(const int32_t *f, const int32_t *g) {       /* сумма f[i]*g[-i], i = 0..9 */
    int32_t lo, hi, a, b, c, d;
#define LA(i) "lw %2," #i "*4(%6)\n\tlw %3,-" #i "*4(%7)\n\t"
#define LB(i) "lw %4," #i "*4(%6)\n\tlw %5,-" #i "*4(%7)\n\t"
    __asm__(".set push\n\t.set reorder\n\t"
            LA(0) LB(1) "mult %2,%3\n\t" LA(2) "madd %4,%5\n\t" LB(3) "madd %2,%3\n\t" LA(4) "madd %4,%5\n\t"
            LB(5) "madd %2,%3\n\t" LA(6) "madd %4,%5\n\t" LB(7) "madd %2,%3\n\t" LA(8) "madd %4,%5\n\t"
            LB(9) "madd %2,%3\n\tmadd %4,%5\n\tmflo %0\n\tmfhi %1\n\t.set pop"
            : "=&r"(lo), "=&r"(hi), "=&r"(a), "=&r"(b), "=&r"(c), "=&r"(d)
            : "r"(f), "r"(g), "m"(*(const int32_t (*)[10])f), "m"(*(const int32_t (*)[10])(g - 9)) : "hi", "lo");
#undef LA
#undef LB
    return FE_HL(lo, hi);
}
#define FE_DOT5(h, a0, b0, a1, b1, a2, b2, a3, b3, a4, b4) do { int32_t lo_, hi_; \
        __asm__("mult %2,%3\n\tmadd %4,%5\n\tmadd %6,%7\n\tmadd %8,%9\n\tmadd %10,%11\n\tmflo %0\n\tmfhi %1" \
                : "=&r"(lo_), "=&r"(hi_) : "r"(a0), "r"(b0), "r"(a1), "r"(b1), "r"(a2), "r"(b2), "r"(a3), "r"(b3), "r"(a4), "r"(b4) \
                : "hi", "lo"); \
        h = FE_HL(lo_, hi_); } while (0)
#define FE_DOT6(h, a0, b0, a1, b1, a2, b2, a3, b3, a4, b4, a5, b5) do { int32_t lo_, hi_; \
        __asm__("mult %2,%3\n\tmadd %4,%5\n\tmadd %6,%7\n\tmadd %8,%9\n\tmadd %10,%11\n\tmadd %12,%13\n\tmflo %0\n\tmfhi %1" \
                : "=&r"(lo_), "=&r"(hi_) : "r"(a0), "r"(b0), "r"(a1), "r"(b1), "r"(a2), "r"(b2), "r"(a3), "r"(b3), "r"(a4), "r"(b4), \
                  "r"(a5), "r"(b5) : "hi", "lo"); \
        h = FE_HL(lo_, hi_); } while (0)
#else
CR_INLINE int64_t dot10(const int32_t *f, const int32_t *g) {
    int64_t s = 0;
    CR_UNROLL
    for (int i = 0; i < 10; i++) s += (int64_t)f[i] * g[-i];
    return s;
}
#define P_(a, b) ((int64_t)(a) * (b))
#define FE_DOT5(h, a0, b0, a1, b1, a2, b2, a3, b3, a4, b4) (h = P_(a0, b0) + P_(a1, b1) + P_(a2, b2) + P_(a3, b3) + P_(a4, b4))
#define FE_DOT6(h, a0, b0, a1, b1, a2, b2, a3, b3, a4, b4, a5, b5) \
        (h = P_(a0, b0) + P_(a1, b1) + P_(a2, b2) + P_(a3, b3) + P_(a4, b4) + P_(a5, b5))
#endif

CR_NOINLINE static void fe_mul(fe r, const fe f, const fe g) {
    int32_t x[20], f1[10], f2[10];          /* x: 19*g, затем g — столбец читается подряд; f1, f2 — копии: r вправе быть f или g */
    int64_t c = 0, ha, hb;
    for (int i = 0; i < 10; i++) { x[i] = 19 * g[i]; x[i + 10] = g[i]; f1[i] = f[i]; f2[i] = f[i] * (1 + (i & 1)); }
    /* Чётный столбец: два нечётных слова (2^25.5, дважды округлённое вверх) дают двойное произведение. Столбец k + 1
     * считается раньше переноса столбца k: его результат (mflo, mfhi) к тому времени уже готов. */
    ha = dot10(f2, x + 10);
    hb = dot10(f1, x + 11);
    FE_C(0, ha); ha = dot10(f2, x + 12);
    FE_C(1, hb); hb = dot10(f1, x + 13);
    FE_C(2, ha); ha = dot10(f2, x + 14);
    FE_C(3, hb); hb = dot10(f1, x + 15);
    FE_C(4, ha); ha = dot10(f2, x + 16);
    FE_C(5, hb); hb = dot10(f1, x + 17);
    FE_C(6, ha); ha = dot10(f2, x + 18);
    FE_C(7, hb); hb = dot10(f1, x + 19);
    FE_C(8, ha);
    FE_C(9, hb);
    FE_WRAP();
}
/* Квадрат: 55 произведений вместо ста (удвоенные и умноженные на 19 и 38 слова — заранее). */
CR_NOINLINE static void fe_sq1(fe r, const fe f) {
    const int32_t f0 = f[0], f1 = f[1], f2 = f[2], f3 = f[3], f4 = f[4], f5 = f[5], f6 = f[6], f7 = f[7], f8 = f[8], f9 = f[9];
    const int32_t d0 = 2 * f0, d1 = 2 * f1, d2 = 2 * f2, d3 = 2 * f3, d4 = 2 * f4, d5 = 2 * f5, d6 = 2 * f6, d7 = 2 * f7;
    const int32_t n5 = 38 * f5, n6 = 19 * f6, n7 = 38 * f7, n8 = 19 * f8, n9 = 38 * f9;
    int64_t c = 0, ha, hb;
    FE_DOT6(ha, f0, f0, d1, n9, d2, n8, d3, n7, d4, n6, f5, n5);
    FE_DOT5(hb, d0, f1, f2, n9, d3, n8, f4, n7, d5, n6);
    FE_C(0, ha); FE_DOT6(ha, d0, f2, d1, f1, d3, n9, d4, n8, d5, n7, f6, n6);
    FE_C(1, hb); FE_DOT5(hb, d0, f3, d1, f2, f4, n9, d5, n8, f6, n7);
    FE_C(2, ha); FE_DOT6(ha, d0, f4, d1, d3, f2, f2, d5, n9, d6, n8, f7, n7);
    FE_C(3, hb); FE_DOT5(hb, d0, f5, d1, f4, d2, f3, f6, n9, d7, n8);
    FE_C(4, ha); FE_DOT6(ha, d0, f6, d1, d5, d2, f4, d3, f3, d7, n9, f8, n8);
    FE_C(5, hb); FE_DOT5(hb, d0, f7, d1, f6, d2, f5, d3, f4, f8, n9);
    FE_C(6, ha); FE_DOT6(ha, d0, f8, d1, d7, d2, f6, d3, d5, f4, f4, f9, n9);
    FE_C(7, hb); FE_DOT5(hb, d0, f9, d1, f8, d2, f7, d3, f6, d4, f5);
    FE_C(8, ha);
    FE_C(9, hb);
    FE_WRAP();
}
CR_NOINLINE static void fe_sub(fe r, const fe f, const fe g) { for (int i = 0; i < 10; i++) r[i] = f[i] - g[i]; }
CR_NOINLINE static void fe_mul_small(fe r, const fe f, uint32_t k) {
    int64_t c = 0;
    for (int i = 0; i < 10; i++) { const int64_t h = (int64_t)f[i] * (int32_t)k; FE_C(i, h); }
    FE_WRAP();
}
CR_SMALL static void fe_from(fe r, const unsigned char s[32]) {
    /* Смещения слов: 0, 26, 51, 77, 102, 128, 153, 179, 204, 230. Перенос приводит слова к границам fe_mul:
     * без него удвоенная константа (ge_cache) переполняла бы 19*g. */
    int64_t c = 0;
    for (int i = 0; i < 10; i++) {
        const unsigned at = (51u * (unsigned)i + 1) / 2, by = at / 8 < 28 ? at / 8 : 28;
        const int64_t h = cr_ld32(s + by) >> (at - 8 * by) & ((1u << (26 - (i & 1))) - 1);
        FE_C(i, h);
    }
    FE_WRAP();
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
/* Нечётные кратные базовой точки B, 3B, ..., 15B аффинно: y+x, y-x, 2dxy (little-endian). Порождено из
 * определения кривой (RFC 8032, 5.1): d = -121665/121666, B = (x, 4/5), x чётный. */
static const unsigned char ED_BT[8][3][32] = {
    { { 0x85, 0x3b, 0x8c, 0xf5, 0xc6, 0x93, 0xbc, 0x2f, 0x19, 0x0e, 0x8c, 0xfb, 0xc6, 0x2d, 0x93, 0xcf, 0xc2, 0x42, 0x3d, 0x64, 0x98, 0x48, 0x0b, 0x27, 0x65, 0xba, 0xd4, 0x33, 0x3a, 0x9d, 0xcf, 0x07 },
      { 0x3e, 0x91, 0x40, 0xd7, 0x05, 0x39, 0x10, 0x9d, 0xb3, 0xbe, 0x40, 0xd1, 0x05, 0x9f, 0x39, 0xfd, 0x09, 0x8a, 0x8f, 0x68, 0x34, 0x84, 0xc1, 0xa5, 0x67, 0x12, 0xf8, 0x98, 0x92, 0x2f, 0xfd, 0x44 },
      { 0x68, 0xaa, 0x7a, 0x87, 0x05, 0x12, 0xc9, 0xab, 0x9e, 0xc4, 0xaa, 0xcc, 0x23, 0xe8, 0xd9, 0x26, 0x8c, 0x59, 0x43, 0xdd, 0xcb, 0x7d, 0x1b, 0x5a, 0xa8, 0x65, 0x0c, 0x9f, 0x68, 0x7b, 0x11, 0x6f } },
    { { 0x30, 0x97, 0xee, 0x4c, 0xa8, 0xb0, 0x25, 0xaf, 0x8a, 0x4b, 0x86, 0xe8, 0x30, 0x84, 0x5a, 0x02, 0x32, 0x67, 0x01, 0x9f, 0x02, 0x50, 0x1b, 0xc1, 0xf4, 0xf8, 0x80, 0x9a, 0x1b, 0x4e, 0x16, 0x7a },
      { 0x65, 0xd2, 0xfc, 0xa4, 0xe8, 0x1f, 0x61, 0x56, 0x7d, 0xba, 0xc1, 0xe5, 0xfd, 0x53, 0xd3, 0x3b, 0xbd, 0xd6, 0x4b, 0x21, 0x1a, 0xf3, 0x31, 0x81, 0x62, 0xda, 0x5b, 0x55, 0x87, 0x15, 0xb9, 0x2a },
      { 0x89, 0xd8, 0xd0, 0x0d, 0x3f, 0x93, 0xae, 0x14, 0x62, 0xda, 0x35, 0x1c, 0x22, 0x23, 0x94, 0x58, 0x4c, 0xdb, 0xf2, 0x8c, 0x45, 0xe5, 0x70, 0xd1, 0xc6, 0xb4, 0xb9, 0x12, 0xaf, 0x26, 0x28, 0x5a } },
    { { 0x33, 0xbb, 0xa5, 0x08, 0x44, 0xbc, 0x12, 0xa2, 0x02, 0xed, 0x5e, 0xc7, 0xc3, 0x48, 0x50, 0x8d, 0x44, 0xec, 0xbf, 0x5a, 0x0c, 0xeb, 0x1b, 0xdd, 0xeb, 0x06, 0xe2, 0x46, 0xf1, 0xcc, 0x45, 0x29 },
      { 0xba, 0xd6, 0x47, 0xa4, 0xc3, 0x82, 0x91, 0x7f, 0xb7, 0x29, 0x27, 0x4b, 0xd1, 0x14, 0x00, 0xd5, 0x87, 0xa0, 0x64, 0xb8, 0x1c, 0xf1, 0x3c, 0xe3, 0xf3, 0x55, 0x1b, 0xeb, 0x73, 0x7e, 0x4a, 0x15 },
      { 0x85, 0x82, 0x2a, 0x81, 0xf1, 0xdb, 0xbb, 0xbc, 0xfc, 0xd1, 0xbd, 0xd0, 0x07, 0x08, 0x0e, 0x27, 0x2d, 0xa7, 0xbd, 0x1b, 0x0b, 0x67, 0x1b, 0xb4, 0x9a, 0xb6, 0x3b, 0x6b, 0x69, 0xbe, 0xaa, 0x43 } },
    { { 0xbf, 0xa3, 0x4e, 0x94, 0xd0, 0x5c, 0x1a, 0x6b, 0xd2, 0xc0, 0x9d, 0xb3, 0x3a, 0x35, 0x70, 0x74, 0x49, 0x2e, 0x54, 0x28, 0x82, 0x52, 0xb2, 0x71, 0x7e, 0x92, 0x3c, 0x28, 0x69, 0xea, 0x1b, 0x46 },
      { 0xb1, 0x21, 0x32, 0xaa, 0x9a, 0x2c, 0x6f, 0xba, 0xa7, 0x23, 0xba, 0x3b, 0x53, 0x21, 0xa0, 0x6c, 0x3a, 0x2c, 0x19, 0x92, 0x4f, 0x76, 0xea, 0x9d, 0xe0, 0x17, 0x53, 0x2e, 0x5d, 0xdd, 0x6e, 0x1d },
      { 0xa2, 0xb3, 0xb8, 0x01, 0xc8, 0x6d, 0x83, 0xf1, 0x9a, 0xa4, 0x3e, 0x05, 0x47, 0x5f, 0x03, 0xb3, 0xf3, 0xad, 0x77, 0x58, 0xba, 0x41, 0x9c, 0x52, 0xa7, 0x90, 0x0f, 0x6a, 0x1c, 0xbb, 0x9f, 0x7a } },
    { { 0x2f, 0x63, 0xa8, 0xa6, 0x8a, 0x67, 0x2e, 0x9b, 0xc5, 0x46, 0xbc, 0x51, 0x6f, 0x9e, 0x50, 0xa6, 0xb5, 0xf5, 0x86, 0xc6, 0xc9, 0x33, 0xb2, 0xce, 0x59, 0x7f, 0xdd, 0x8a, 0x33, 0xed, 0xb9, 0x34 },
      { 0x64, 0x80, 0x9d, 0x03, 0x7e, 0x21, 0x6e, 0xf3, 0x9b, 0x41, 0x20, 0xf5, 0xb6, 0x81, 0xa0, 0x98, 0x44, 0xb0, 0x5e, 0xe7, 0x08, 0xc6, 0xcb, 0x96, 0x8f, 0x9c, 0xdc, 0xfa, 0x51, 0x5a, 0xc0, 0x49 },
      { 0x1b, 0xaf, 0x45, 0x90, 0xbf, 0xe8, 0xb4, 0x06, 0x2f, 0xd2, 0x19, 0xa7, 0xe8, 0x83, 0xff, 0xe2, 0x16, 0xcf, 0xd4, 0x93, 0x29, 0xfc, 0xf6, 0xaa, 0x06, 0x8b, 0x00, 0x1b, 0x02, 0x72, 0xc1, 0x73 } },
    { { 0xde, 0x2a, 0x80, 0x8a, 0x84, 0x00, 0xbf, 0x2f, 0x27, 0x2e, 0x30, 0x02, 0xcf, 0xfe, 0xd9, 0xe5, 0x06, 0x34, 0x70, 0x17, 0x71, 0x84, 0x3e, 0x11, 0xaf, 0x8f, 0x6d, 0x54, 0xe2, 0xaa, 0x75, 0x42 },
      { 0x48, 0x43, 0x86, 0x49, 0x02, 0x5b, 0x5f, 0x31, 0x81, 0x83, 0x08, 0x77, 0x69, 0xb3, 0xd6, 0x3e, 0x95, 0xeb, 0x8d, 0x6a, 0x55, 0x75, 0xa0, 0xa3, 0x7f, 0xc7, 0xd5, 0x29, 0x80, 0x59, 0xab, 0x18 },
      { 0xe9, 0x89, 0x60, 0xfd, 0xc5, 0x2c, 0x2b, 0xd8, 0xa4, 0xe4, 0x82, 0x32, 0xa1, 0xb4, 0x1e, 0x03, 0x22, 0x86, 0x1a, 0xb5, 0x99, 0x11, 0x31, 0x44, 0x48, 0xf9, 0x3d, 0xb5, 0x22, 0x55, 0xc6, 0x3d } },
    { { 0x6d, 0x7f, 0x00, 0xa2, 0x22, 0xc2, 0x70, 0xbf, 0xdb, 0xde, 0xbc, 0xb5, 0x9a, 0xb3, 0x84, 0xbf, 0x07, 0xba, 0x07, 0xfb, 0x12, 0x0e, 0x7a, 0x53, 0x41, 0xf2, 0x46, 0xc3, 0xee, 0xd7, 0x4f, 0x23 },
      { 0x93, 0xbf, 0x7f, 0x32, 0x3b, 0x01, 0x6f, 0x50, 0x6b, 0x6f, 0x77, 0x9b, 0xc9, 0xeb, 0xfc, 0xae, 0x68, 0x59, 0xad, 0xaa, 0x32, 0xb2, 0x12, 0x9d, 0xa7, 0x24, 0x60, 0x17, 0x2d, 0x88, 0x67, 0x02 },
      { 0x78, 0xa3, 0x2e, 0x73, 0x19, 0xa1, 0x60, 0x53, 0x71, 0xd4, 0x8d, 0xdf, 0xb1, 0xe6, 0x37, 0x24, 0x33, 0xe5, 0xa7, 0x91, 0xf8, 0x37, 0xef, 0xa2, 0x63, 0x78, 0x09, 0xaa, 0xfd, 0xa6, 0x7b, 0x49 } },
    { { 0xa0, 0xea, 0xcf, 0x13, 0x03, 0xcc, 0xce, 0x24, 0x6d, 0x24, 0x9c, 0x18, 0x8d, 0xc2, 0x48, 0x86, 0xd0, 0xd4, 0xf2, 0xc1, 0xfa, 0xbd, 0xbd, 0x2d, 0x2b, 0xe7, 0x2d, 0xf1, 0x17, 0x29, 0xe2, 0x61 },
      { 0x0b, 0xcf, 0x8c, 0x46, 0x86, 0xcd, 0x0b, 0x04, 0xd6, 0x10, 0x99, 0x2a, 0xa4, 0x9b, 0x82, 0xd3, 0x92, 0x51, 0xb2, 0x07, 0x08, 0x30, 0x08, 0x75, 0xbf, 0x5e, 0xd0, 0x18, 0x42, 0xcd, 0xb5, 0x43 },
      { 0x16, 0xb5, 0xd0, 0x9b, 0x2f, 0x76, 0x9a, 0x5d, 0xee, 0xde, 0x3f, 0x37, 0x4e, 0xaf, 0x38, 0xeb, 0x70, 0x42, 0xd6, 0x93, 0x7d, 0x5a, 0x2e, 0x03, 0x42, 0xd8, 0xe4, 0x0a, 0x21, 0x61, 0x1d, 0x51 } },
};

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
/* affine — у q координата Z единица (кратное базовой точки из таблицы): 2*Z1*Z2 — просто удвоение. */
CR_NOINLINE static void ge_add(struct ge *r, const struct ge *p, const struct ge_c *q, int neg, int affine) {
    fe a, b, c, d, e, f, g, h;
    fe_sub(a, p->y, p->x); fe_mul(a, a, neg ? q->yx : q->ym);
    fe_add(b, p->y, p->x); fe_mul(b, b, neg ? q->ym : q->yx);
    fe_mul(c, p->t, q->td);
    if (affine) fe_add(d, p->z, p->z);
    else fe_mul(d, p->z, q->z2);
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
    for (int i = 1; i < 8; i++) { ge_add(&s, &s, &c, 0, 0); ge_cache(&t[i], &s); }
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
    struct ge a, r;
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
    odd_multiples(ta, &a);
    for (int i = 0; i < 8; i++) { fe_from(tb[i].yx, ED_BT[i][0]); fe_from(tb[i].ym, ED_BT[i][1]); fe_from(tb[i].td, ED_BT[i][2]); }
    slide(sa, hr);
    slide(sb, sig + 32);
    /* R = S*B - h*A */
    fe_set(r.x, 0); fe_set(r.y, 1); fe_set(r.z, 1); fe_set(r.t, 0);
    int i = 255;
    while (i >= 0 && !sa[i] && !sb[i]) i--;
    for (; i >= 0; i--) {
        ge_dbl(&r, &r, sa[i] || sb[i]);
        if (sa[i]) ge_add(&r, &r, &ta[(sa[i] < 0 ? -sa[i] : sa[i]) / 2], sa[i] > 0, 0);
        if (sb[i]) ge_add(&r, &r, &tb[(sb[i] < 0 ? -sb[i] : sb[i]) / 2], sb[i] < 0, 1);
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
