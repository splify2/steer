/* GHASH без команд CLMUL и без таблиц: таблица по секрету H (или по данным) видна через кэш.
 *
 * Умножение многочленов над GF(2) собирается из обычных целых умножений: биты операнда разрежены по четырём
 * маскам через четыре позиции, и сумма до восьми единиц в позиции не переносится в соседнюю нужную (приём
 * известен по BearSSL, ctmul). Время целочисленного умножения не зависит от операндов у всех процессоров
 * роутеров (MIPS 24K/74K/1004K, Cortex-A7/A9/A53/A72); у Cortex-M3 зависит, но это не наша цель.
 * На NEON без PMULL.64 вместо этого — vmull_p8, умножение многочленов по восемь бит.
 *
 * Представление — то же POLYVAL, что у аппаратного пути (cr_gcm_hw.inc): h[0..1] = byterev(H)*x. */
#include "cr.h"
#if defined(__ARM_NEON)
#include <arm_neon.h>
#endif

typedef struct { uint64_t lo, hi; } p128;

#if defined(__ARM_NEON)
/* 64x64 -> 128 из 8x8 -> 16 (Câmara, Gouvêa, López, Dahab, «Fast software polynomial multiplication on ARM
 * processors using the NEON engine»): частичные произведения со сдвигом операнда на 1..4 байта. */
CR_INLINE uint8x16_t pext(uint8x16_t a, uint8x16_t b, int n) {
    switch (n) {
        case 1: return vextq_u8(a, b, 15);
        case 2: return vextq_u8(a, b, 14);
        case 3: return vextq_u8(a, b, 13);
    }
    return vextq_u8(a, b, 12);
}
#define P8(x) vreinterpret_p8_u64(vcreate_u64(x))
#define MP(a, b) vreinterpretq_u8_p16(vmull_p8(a, b))
CR_INLINE p128 clmul(uint64_t x, uint64_t y) {
    const poly8x8_t a = P8(x), b = P8(y);
    /* L_i + R_i — слагаемые с разностью байтовых индексов ±i; лишние старшие части снимает маска. */
#define ROT(v, n) vext_p8(v, v, n)
    const uint8x16_t z = vdupq_n_u8(0);
    uint8x16_t d = MP(a, b);
    uint8x16_t l1 = veorq_u8(MP(ROT(a, 1), b), MP(a, ROT(b, 1)));
    uint8x16_t l2 = veorq_u8(MP(ROT(a, 2), b), MP(a, ROT(b, 2)));
    uint8x16_t l3 = veorq_u8(MP(ROT(a, 3), b), MP(a, ROT(b, 3)));
    uint8x16_t l4 = MP(a, ROT(b, 4));
#undef ROT
    /* В l_i произведение байт с суммой индексов s < 8 лежит в верных 64 битах со сдвигом i байт, а с s >= 8 —
     * в неверной половине: перенос половин — сложением с маской. */
#define FIX(v, keep) do { \
        uint64x2_t q = vreinterpretq_u64_u8(v); \
        uint64x1_t lo_ = vget_low_u64(q), hi_ = vget_high_u64(q); \
        lo_ = veor_u64(lo_, hi_); \
        hi_ = vand_u64(hi_, vcreate_u64(keep)); \
        lo_ = veor_u64(lo_, hi_); \
        v = vreinterpretq_u8_u64(vcombine_u64(lo_, hi_)); \
    } while (0)
    FIX(l1, 0x0000ffffffffffffull);
    FIX(l2, 0x00000000ffffffffull);
    FIX(l3, 0x000000000000ffffull);
    FIX(l4, 0);
#undef FIX
    d = veorq_u8(d, veorq_u8(veorq_u8(pext(z, l1, 1), pext(z, l2, 2)), veorq_u8(pext(z, l3, 3), pext(z, l4, 4))));
    const uint64x2_t r = vreinterpretq_u64_u8(d);
    p128 o = { vgetq_lane_u64(r, 0), vgetq_lane_u64(r, 1) };
    return o;
}
#elif defined(CR_64)
CR_INLINE p128 clmul(uint64_t x, uint64_t y) {
    /* По четыре маски 0x1111..: в позиции копится не больше шестнадцати единиц, и шестнадцатая переполнила бы
     * четыре бита, поэтому половины по 32 бита считаются Карацубой в 64-битных словах. */
    const uint64_t m = 0x1111111111111111ull;
#define MUL32(r, a, b) do { \
        const uint64_t a0 = (a) & m, a1 = (a) & m << 1, a2 = (a) & m << 2, a3 = (a) & m << 3; \
        const uint64_t b0 = (b) & m, b1 = (b) & m << 1, b2 = (b) & m << 2, b3 = (b) & m << 3; \
        r = ((a0 * b0 ^ a1 * b3 ^ a2 * b2 ^ a3 * b1) & m) | ((a0 * b1 ^ a1 * b0 ^ a2 * b3 ^ a3 * b2) & m << 1) | \
            ((a0 * b2 ^ a1 * b1 ^ a2 * b0 ^ a3 * b3) & m << 2) | ((a0 * b3 ^ a1 * b2 ^ a2 * b1 ^ a3 * b0) & m << 3); \
    } while (0)
    const uint64_t xl = (uint32_t)x, xh = x >> 32, yl = (uint32_t)y, yh = y >> 32;
    uint64_t l, h, t;
    MUL32(l, xl, yl);
    MUL32(h, xh, yh);
    MUL32(t, xl ^ xh, yl ^ yh);
    t ^= l ^ h;
    p128 o = { l ^ t << 32, h ^ t >> 32 };
    return o;
}
#else
/* Здесь маски стоят через пять позиций: единиц в позиции копится до 31, и пять произведений складываются в
 * накопителе умножителя (maddu у MIPS, umlal у ARM) без выгрузки. Перенос возможен только у класса 1 — там в
 * худшем случае 32 единицы, поэтому он разбит на две суммы. Бит 32 приходится на класс 2, отсюда сдвиг масок
 * старшей половины. */
#if defined(__mips__) && __mips_isa_rev >= 1
#define MF(lo, hi) "\n\tmflo %0\n\tmfhi %1" : "=&r"(lo), "=&r"(hi)
#define ACC5(lo, hi, a, b, c, d, e, f, g, h, i, j) __asm__("multu %2, %3\n\tmaddu %4, %5\n\tmaddu %6, %7\n\t" \
    "maddu %8, %9\n\tmaddu %10, %11" MF(lo, hi) : "r"(a), "r"(b), "r"(c), "r"(d), "r"(e), "r"(f), "r"(g), "r"(h), "r"(i), "r"(j) : "hi", "lo")
#define ACC3(lo, hi, a, b, c, d, e, f) __asm__("multu %2, %3\n\tmaddu %4, %5\n\tmaddu %6, %7" \
    MF(lo, hi) : "r"(a), "r"(b), "r"(c), "r"(d), "r"(e), "r"(f) : "hi", "lo")
#define ACC2(lo, hi, a, b, c, d) __asm__("multu %2, %3\n\tmaddu %4, %5" MF(lo, hi) : "r"(a), "r"(b), "r"(c), "r"(d) : "hi", "lo")
#else
#define U(p, q) ((uint64_t)(p) * (q))
#define SPLIT(lo, hi, v) do { const uint64_t v_ = v; lo = (uint32_t)v_; hi = (uint32_t)(v_ >> 32); } while (0)
#define ACC5(lo, hi, a, b, c, d, e, f, g, h, i, j) SPLIT(lo, hi, U(a, b) + U(c, d) + U(e, f) + U(g, h) + U(i, j))
#define ACC3(lo, hi, a, b, c, d, e, f) SPLIT(lo, hi, U(a, b) + U(c, d) + U(e, f))
#define ACC2(lo, hi, a, b, c, d) SPLIT(lo, hi, U(a, b) + U(c, d))
#endif
CR_INLINE uint64_t clmul32(uint32_t a, uint32_t b) {
    const uint32_t m0 = 0x42108421u, m1 = 0x84210842u, m2 = 0x08421084u, m3 = 0x10842108u, m4 = 0x21084210u;
    const uint32_t a0 = a & m0, a1 = a & m1, a2 = a & m2, a3 = a & m3, a4 = a & m4;
    const uint32_t b0 = b & m0, b1 = b & m1, b2 = b & m2, b3 = b & m3, b4 = b & m4;
    uint32_t lo, hi, l, h, l2, h2;
    ACC5(l, h, a0, b0, a1, b4, a2, b3, a3, b2, a4, b1);
    lo = l & m0; hi = h & m3;
    ACC3(l, h, a0, b1, a1, b0, a2, b4);
    ACC2(l2, h2, a3, b3, a4, b2);
    lo |= (l ^ l2) & m1; hi |= (h ^ h2) & m4;
    ACC5(l, h, a0, b2, a1, b1, a2, b0, a3, b4, a4, b3);
    lo |= l & m2; hi |= h & m0;
    ACC5(l, h, a0, b3, a1, b2, a2, b1, a3, b0, a4, b4);
    lo |= l & m3; hi |= h & m1;
    ACC5(l, h, a0, b4, a1, b3, a2, b2, a3, b1, a4, b0);
    lo |= l & m4; hi |= h & m2;
    return (uint64_t)hi << 32 | lo;
}
CR_INLINE p128 clmul(uint64_t x, uint64_t y) {
    const uint32_t xl = (uint32_t)x, xh = (uint32_t)(x >> 32), yl = (uint32_t)y, yh = (uint32_t)(y >> 32);
    const uint64_t l = clmul32(xl, yl), h = clmul32(xh, yh);
    const uint64_t t = clmul32(xl ^ xh, yl ^ yh) ^ l ^ h;
    p128 o = { l ^ t << 32, h ^ t >> 32 };
    return o;
}
#endif

void cr_ghash_setup(uint64_t h[24], const unsigned char hb[16]) {
    const uint64_t hi = cr_ld64be(hb), lo = cr_ld64be(hb + 8), c = 0 - (hi >> 63);
    h[1] = (hi << 1 | lo >> 63) ^ (c & 0xc200000000000000ull);
    h[0] = (lo << 1) ^ (c & 1);
    h[2] = h[0] ^ h[1];
}

void cr_ghash_blocks(const uint64_t h[24], unsigned char y[16], const unsigned char *p, size_t blocks) {
    if (!blocks) return;
    const uint64_t h0 = h[0], h1 = h[1], hf = h[2];
    uint64_t y1 = cr_ld64be(y), y0 = cr_ld64be(y + 8);
    while (blocks--) {
        y1 ^= cr_ld64be(p);
        y0 ^= cr_ld64be(p + 8);
        p += 16;
        const p128 l = clmul(y0, h0), u = clmul(y1, h1), t = clmul(y0 ^ y1, hf);
        const uint64_t m0 = t.lo ^ l.lo ^ u.lo, m1 = t.hi ^ l.hi ^ u.hi;
        uint64_t r0 = l.lo, r1 = l.hi ^ m0, r2 = u.lo ^ m1, r3 = u.hi;
        /* Деление на x^128: младшие слова гасятся прибавлением кратного модуля x^128 + x^127 + x^126 + x^121 + 1. */
        r1 ^= r0 << 63 ^ r0 << 62 ^ r0 << 57;
        r2 ^= r0 ^ r0 >> 1 ^ r0 >> 2 ^ r0 >> 7;
        r2 ^= r1 << 63 ^ r1 << 62 ^ r1 << 57;
        r3 ^= r1 ^ r1 >> 1 ^ r1 >> 2 ^ r1 >> 7;
        y0 = r2;
        y1 = r3;
    }
    cr_st64be(y, y1);
    cr_st64be(y + 8, y0);
}
