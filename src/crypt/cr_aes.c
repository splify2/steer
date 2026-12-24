/* AES-128/256: развёртка ключа, блок в обе стороны, гамма CTR, режим GCM (FIPS 197, SP 800-38D).
 *
 * ДВА ПУТИ, ОБА ПОСТОЯННОГО ВРЕМЕНИ.
 *   Аппаратный — AES-NI + PCLMULQDQ (x86_64) и расширение Crypto (aarch64): cr_gcm_hw.inc, выбор по cr_cpu.
 *   Программный — битовые плоскости (cr_aes_bs.inc): два блока за раз на 32-битных словах (mips, armv7 без NEON),
 *   восемь на SSE2 и NEON (x86_64 без AES-NI, armv7 с NEON, aarch64 без Crypto — Raspberry Pi 4). Табличного AES
 *   здесь нет: выборка по секрету видна соседу по кэшу, а на роутере общий кэш у сетевого стека и всего прочего.
 *
 * Ключи раундов в контексте лежат в том виде, какой нужен пути: аппаратному — обычные, программному — сдвинутые
 * и сложенные в плоскости (soft_keys). */
#include "cr.h"
#if defined(__x86_64__)
#include <immintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

/* ---- программный AES -------------------------------------------------------------------------- */

#define BS_CAT_(a, b) a##b
#define BS_CAT(a, b) BS_CAT_(a, b)
#define BS_(name) BS_CAT(BS_PRE, name)

/* 32 бита, два блока. Байт r слова — строка r; в байте биты 2c и 2c+1 — столбец c первого и второго блока.
 * Одиночные операции (развёртка ключа, обратный блок) идут этой же шириной на всех целях. */
#define W uint32_t
#define BS_PRE bs32_
#define BS_MASK(m) (0x01010101u * (m))
CR_INLINE uint32_t bs32_col(uint32_t x, unsigned i) {               /* столбец c <- c+i в каждой строке */
    const uint32_t m = 0x01010101u * (0xffu >> 2 * i);
    return i ? (x >> 2 * i & m) | (x << (8 - 2 * i) & ~m) : x;
}
#define BS_R1(x, i) bs32_col(cr_ror32(x, 8), i)
#define BS_R2(x, i) bs32_col(cr_ror32(x, 16), 2 * (i) & 3)
CR_INLINE uint32_t bs32_sr(uint32_t x) {
    return (x & 0x000000ffu) | ((x >> 2) & 0x00003f00u) | ((x << 6) & 0x0000c000u) |
           ((x >> 4) & 0x000f0000u) | ((x << 4) & 0x00f00000u) | ((x >> 6) & 0x03000000u) | ((x << 2) & 0xfc000000u);
}
CR_INLINE uint32_t bs32_sr2(uint32_t x) { const uint32_t t = (x ^ x >> 4) & 0x0f000f00u; return x ^ t ^ t << 4; }
#define BS_SR2(x) bs32_sr2(x)
#if CR_AES_RK == 480
CR_INLINE void bs32_key(uint32_t q[8], const struct cr_aes *k, unsigned r) {
    uint32_t w[8];
    memcpy(w, __builtin_assume_aligned(k->rk + 32 * r, 16), 32);        /* rk выровнен типом: на MIPS это lw, а не lwl и lwr */
    for (int i = 0; i < 8; i++) q[i] ^= w[i];
}
#else
CR_INLINE void bs32_key(uint32_t q[8], const struct cr_aes *k, unsigned r) { (void)q; (void)k; (void)r; }
#endif
#include "cr_aes_bs.inc"
#undef W
#undef BS_PRE
#undef BS_MASK
#undef BS_R1
#undef BS_R2
#undef BS_SR2

#if defined(__ARM_NEON)
#define BS_BLOCKS 8
/* 16 байт, восемь блоков. Байт плоскости — байт блока в обычном порядке, бит в байте — номер блока. */
typedef uint8x16_t cr_bsv;
#define W cr_bsv
#define BS_PRE bsv_
#define BS_MASK(m) vdupq_n_u8(m)
CR_INLINE uint8x16_t bsv_tbl(uint8x16_t t, uint8x16_t i) {
#if defined(__aarch64__)
    return vqtbl1q_u8(t, i);
#else
    uint8x8x2_t p = { { vget_low_u8(t), vget_high_u8(t) } };
    return vcombine_u8(vtbl2_u8(p, vget_low_u8(i)), vtbl2_u8(p, vget_high_u8(i)));
#endif
}
static const uint8_t bsv_i_r1[4][16] = {
    { 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12 }, { 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0 },
    { 9, 10, 11, 8, 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4 }, { 13, 14, 15, 12, 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8 } };
static const uint8_t bsv_i_sr2[16] = { 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12, 5, 14, 7 };
CR_INLINE uint8x16_t bsv_r2(uint8x16_t x, unsigned i) {
    x = vreinterpretq_u8_u16(vrev32q_u16(vreinterpretq_u16_u8(x)));
    return i & 1 ? vextq_u8(x, x, 8) : x;
}
#define BS_R1(x, i) bsv_tbl(x, vld1q_u8(bsv_i_r1[i]))
#define BS_R2(x, i) bsv_r2(x, i)
#define BS_SR2(x) bsv_tbl(x, vld1q_u8(bsv_i_sr2))
CR_INLINE void bsv_key(uint8x16_t q[8], const struct cr_aes *k, unsigned r) {
    const uint8x16_t w = vld1q_u8(k->rk + 16 * r);
    for (int i = 0; i < 8; i++) q[i] = veorq_u8(q[i], vtstq_u8(w, vdupq_n_u8((uint8_t)(1u << i))));
}
#include "cr_aes_bs.inc"
CR_NOINLINE static void soft_blocks(const struct cr_aes *k, unsigned char *b) {     /* восемь блоков на месте */
    uint8x16_t q[8];
    for (int i = 0; i < 8; i++) q[i] = vld1q_u8(b + 16 * i);
    bsv_rounds(k, q);
    for (int i = 0; i < 8; i++) vst1q_u8(b + 16 * i, q[i]);
}
/* Байты ключа раунда r, сдвинутые на -r шагов ShiftRows. */
static void soft_key(struct cr_aes *k, unsigned r, const unsigned char *raw, unsigned shift, unsigned char x) {
    for (unsigned i = 0; i < 16; i++) k->rk[16 * r + i] = raw[(i - 4 * shift * (i & 3)) & 15] ^ x;
}
#elif defined(__x86_64__) && !defined(CR_FORCE32)
#define BS_BLOCKS 8
/* Две половины по 64 бита, в каждой четыре блока: 16 бит — строка, в ней 4 бита на столбец, по биту на блок. */
typedef uint64_t cr_bsv __attribute__((vector_size(16)));
typedef uint16_t cr_bsh __attribute__((vector_size(16)));
#define W cr_bsv
#define BS_PRE bsv_
#define V64(x) ((cr_bsv){ x, x })
#define BS_MASK(m) V64(0x0101010101010101ull * (m))
CR_INLINE cr_bsv bsv_col(cr_bsv x, unsigned i) {
    const cr_bsh h = (cr_bsh)x;
    return i ? (cr_bsv)(h >> 4 * i | h << (16 - 4 * i)) : x;
}
#define BS_R1(x, i) bsv_col((x) >> 16 | (x) << 48, i)
#define BS_R2(x, i) bsv_col((x) >> 32 | (x) << 32, 2 * (i) & 3)
CR_INLINE cr_bsv bsv_sr2(cr_bsv x) { const cr_bsv t = (x ^ x >> 8) & V64(0x00ff000000ff0000ull); return x ^ t ^ t << 8; }
#define BS_SR2(x) bsv_sr2(x)
/* Ключ раунда — те же 16 байт: по четыре плоскости в слове, бит на байт ключа. */
CR_INLINE void bsv_key(cr_bsv q[8], const struct cr_aes *k, unsigned r) {
    for (unsigned h = 0; h < 2; h++) {
        const cr_bsv w = V64(cr_ld64(k->rk + 16 * r + 8 * h));
        for (unsigned i = 0; i < 4; i++) {
            const cr_bsv b = w >> i & V64(0x1111111111111111ull);
            q[4 * h + i] ^= (b << 4) - b;
        }
    }
}
#include "cr_aes_bs.inc"
CR_NOINLINE static void soft_blocks(const struct cr_aes *k, unsigned char *b) {
    __m128i z[8];
    cr_bsv q[8];
    for (int i = 0; i < 8; i++) {
        const __m128i x = _mm_loadu_si128((const __m128i *)(b + 16 * i));
        z[i] = _mm_unpacklo_epi8(x, _mm_srli_si128(x, 8));
    }
    for (int i = 0; i < 4; i++) {
        q[i] = (cr_bsv)_mm_unpacklo_epi64(z[i], z[i + 4]);
        q[i + 4] = (cr_bsv)_mm_unpackhi_epi64(z[i], z[i + 4]);
    }
    bsv_rounds(k, q);
    for (int i = 0; i < 4; i++) {
        z[i] = _mm_unpacklo_epi64((__m128i)q[i], (__m128i)q[i + 4]);
        z[i + 4] = _mm_unpackhi_epi64((__m128i)q[i], (__m128i)q[i + 4]);
    }
    for (int i = 0; i < 8; i++)
        _mm_storeu_si128((__m128i *)(b + 16 * i), _mm_packus_epi16(_mm_and_si128(z[i], _mm_set1_epi16(0xff)), _mm_srli_epi16(z[i], 8)));
}
static void soft_key(struct cr_aes *k, unsigned r, const unsigned char *raw, unsigned shift, unsigned char x) {
    unsigned char p[16];
    for (unsigned i = 0; i < 16; i++) p[i] = raw[(i - 4 * shift * (i & 3)) & 15] ^ x;
    const __m128i v = _mm_loadu_si128((const __m128i *)p), z = _mm_unpacklo_epi8(v, _mm_srli_si128(v, 8));
    cr_bsv q[8] = { (cr_bsv)z };
    q[4] = (cr_bsv)_mm_srli_si128(z, 8);
    bsv_ortho(q);
    for (unsigned h = 0; h < 2; h++) {
        const cr_bsv w = q[4 * h] | q[4 * h + 1] << 1 | q[4 * h + 2] << 2 | q[4 * h + 3] << 3;
        cr_st64(k->rk + 16 * r + 8 * h, w[0]);
    }
    cr_wipe(p, sizeof p);
}
#else
#define BS_BLOCKS 2
CR_NOINLINE static void soft_blocks(const struct cr_aes *k, unsigned char *b) {
    uint32_t q[8];
    for (int c = 0; c < 4; c++) { q[2 * c] = cr_ld32(b + 4 * c); q[2 * c + 1] = cr_ld32(b + 16 + 4 * c); }
    bs32_rounds(k, q);
    for (int c = 0; c < 4; c++) { cr_st32(b + 4 * c, q[2 * c]); cr_st32(b + 16 + 4 * c, q[2 * c + 1]); }
}
static void soft_key(struct cr_aes *k, unsigned r, const unsigned char *raw, unsigned shift, unsigned char x) {
    uint32_t q[8];
    for (int c = 0; c < 4; c++) q[2 * c] = q[2 * c + 1] = cr_ld32(raw + 4 * c) ^ 0x01010101u * x;
    bs32_ortho(q);
    for (; shift & 3; shift++) for (int i = 0; i < 8; i++) q[i] = bs32_sr(q[i]);
    memcpy(k->rk + 32 * r, q, 32);
}
#endif

/* Ключ раунда r стоит после r-го сдвига; последний — перед SR^2, то есть сдвинут на те же два шага. */
static void soft_keys(struct cr_aes *k, const unsigned char *raw) {
    for (unsigned r = 0; r <= k->nr; r++) soft_key(k, r, raw + 16 * r, r & 3, r ? 0x63 : 0);
}

CR_INLINE void bs32_sbox63(uint32_t q[8]) { bs32_sbox(q); q[0] = ~q[0]; q[1] = ~q[1]; q[5] = ~q[5]; q[6] = ~q[6]; }

CR_NOINLINE static uint32_t soft_subword(uint32_t x) {
    uint32_t q[8] = { x };
    bs32_ortho(q);
    bs32_sbox63(q);
    bs32_ortho(q);
    return q[0];
}

/* Обратный блок. S^-1 = L^-1 . S . L^-1, где L — линейная часть S-бокса с константой: отдельной схемы нет,
 * дешифрование одного блока — редкость (идентификаторы VMess и shadowsocks 2022). */
static void inv_affine(uint32_t q[8]) {
    const uint32_t a = ~q[0], b = ~q[1], c = q[2], d = q[3], e = q[4], f = ~q[5], g = ~q[6], h = q[7];
    q[7] = b ^ e ^ g; q[6] = a ^ d ^ f; q[5] = h ^ c ^ e; q[4] = g ^ b ^ d;
    q[3] = f ^ a ^ c; q[2] = e ^ h ^ b; q[1] = d ^ g ^ a; q[0] = c ^ f ^ h;
}

/* raw — обычные ключи раундов. */
CR_SMALL static void soft_dec(const unsigned char *raw, unsigned nr, const unsigned char in[16], unsigned char out[16]) {
    uint32_t q[8], rk[8];
    for (int c = 0; c < 4; c++) { q[2 * c] = cr_ld32(in + 4 * c); q[2 * c + 1] = 0; }
    bs32_ortho(q);
    for (unsigned r = nr;; r--) {
        for (int c = 0; c < 4; c++) rk[2 * c] = rk[2 * c + 1] = cr_ld32(raw + 16 * r + 4 * c);
        bs32_ortho(rk);
        for (int i = 0; i < 8; i++) q[i] ^= rk[i];
        if (!r) break;
        if (r != nr) {
            /* InvMixColumns = MixColumns . (x -> x ^ 4*(x ^ rot2(x))) */
            uint32_t d[8], u[8];
            for (int i = 0; i < 8; i++) d[i] = q[i] ^ cr_ror32(q[i], 16);
            q[0] ^= d[6]; q[1] ^= d[6] ^ d[7]; q[2] ^= d[0] ^ d[7]; q[3] ^= d[1] ^ d[6];
            q[4] ^= d[2] ^ d[6] ^ d[7]; q[5] ^= d[3] ^ d[7]; q[6] ^= d[4]; q[7] ^= d[5];
            for (int i = 0; i < 8; i++) { u[i] = cr_ror32(q[i], 8); d[i] = q[i] ^ u[i]; }
            for (int i = 7; i >= 0; i--) {
                uint32_t x = i ? d[i - 1] : d[7];
                if (i == 1 || i == 3 || i == 4) x ^= d[7];
                q[i] = x ^ u[i] ^ cr_ror32(d[i], 16);
            }
        }
        for (int i = 0; i < 8; i++) q[i] = bs32_sr(bs32_sr(bs32_sr(q[i])));     /* InvShiftRows */
        inv_affine(q);
        bs32_sbox63(q);
        inv_affine(q);
    }
    bs32_ortho(q);
    for (int c = 0; c < 4; c++) cr_st32(out + 4 * c, q[2 * c]);
    cr_wipe(q, sizeof q);
    cr_wipe(rk, sizeof rk);
}

/* ---- аппаратный AES --------------------------------------------------------------------------- */

#if defined(__x86_64__)
#define CR_HW 1
/* Без avx в списке: кодировка VEX здесь ничего не даёт (zig cc, ключи поставки: разница в пределах шума), а
 * требование AVX отнимало AES-NI у процессоров без него — Atom от Silvermont до Gracemont-без-AVX (J1900, J4125,
 * N5105, C3000), Westmere, Pentium и Celeron до Tiger Lake. Широкий путь (WIDE_FN) требует AVX2 сам. */
#define HW_FN __attribute__((target("aes,pclmul,ssse3")))
typedef __m128i hv;
#define HV_LD(p) _mm_loadu_si128((const __m128i *)(p))
#define HV_ST(p, v) _mm_storeu_si128((__m128i *)(p), v)
#define HV_XOR(a, b) _mm_xor_si128(a, b)
#define HV_ZERO _mm_setzero_si128()
/* x — после подмешивания нулевого ключа; раунд i подмешивает ключ i. */
#define HV_FIRST(x, k0) _mm_xor_si128(x, k0)
#define HV_ROUND(x, ki) _mm_aesenc_si128(x, ki)
#define HV_LAST(x, kn) _mm_aesenclast_si128(x, kn)
#define HV_REV(x) _mm_shuffle_epi8(x, _mm_set_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15))
#define HV_LO(a, b) _mm_clmulepi64_si128(a, b, 0x00)
#define HV_HI(a, b) _mm_clmulepi64_si128(a, b, 0x11)
#define HV_MID(a, b) _mm_clmulepi64_si128(a, b, 0x00)       /* операнды уже сложены половинами */
#define HV_HL(a, b) _mm_clmulepi64_si128(a, b, 0x10)        /* младшая a на старшую b */
#define HV_FOLD(a) _mm_xor_si128(a, _mm_shuffle_epi32(a, 0x4e))
#define HV_SWAP(a) _mm_shuffle_epi32(a, 0x4e)
#define HV_SHL64(a) _mm_slli_si128(a, 8)
#define HV_SHR64(a) _mm_srli_si128(a, 8)
#define HV_ADD32(a, b) _mm_add_epi32(a, b)
#define HV_CTR(v) _mm_set_epi32(0, 0, 0, (int)(v))          /* в развёрнутом блоке счётчик — младшее слово */
#define HV_POLY _mm_set_epi64x(0, (long long)0xc200000000000000ull)
#define HV_AND(a, b) _mm_and_si128(a, b)
#define HV_SET64(hi, lo) _mm_set_epi64x((long long)(hi), (long long)(lo))
#define HV_GET_LO(v) ((uint64_t)_mm_cvtsi128_si64(v))
#define HV_GET_HI(v) ((uint64_t)_mm_cvtsi128_si64(_mm_unpackhi_epi64(v, v)))
#define HV_DUP32(w) _mm_shuffle_epi32(_mm_cvtsi32_si128((int)(w)), 0)
#define HV_GET32(v) ((uint32_t)_mm_cvtsi128_si32(v))
#elif defined(__aarch64__) && !defined(CR_BE)
#define CR_HW 1
#if defined(__clang__)
#define HW_FN __attribute__((target("aes")))
#else
#define HW_FN __attribute__((target("+crypto")))
#endif
typedef uint8x16_t hv;
#define HV_LD(p) vld1q_u8((const uint8_t *)(p))
#define HV_ST(p, v) vst1q_u8((uint8_t *)(p), v)
#define HV_XOR(a, b) veorq_u8(a, b)
#define HV_ZERO vdupq_n_u8(0)
#define HV_ARM_ROUNDS 1
#define HV_REV(x) vextq_u8(vrev64q_u8(x), vrev64q_u8(x), 8)
#define HV_P(a, i) ((poly64_t)vgetq_lane_u64(vreinterpretq_u64_u8(a), i))
#define HV_LO(a, b) vreinterpretq_u8_p128(vmull_p64(HV_P(a, 0), HV_P(b, 0)))
#define HV_HI(a, b) vreinterpretq_u8_p128(vmull_high_p64(vreinterpretq_p64_u8(a), vreinterpretq_p64_u8(b)))
#define HV_MID(a, b) HV_LO(a, b)
#define HV_HL(a, b) vreinterpretq_u8_p128(vmull_p64(HV_P(a, 0), HV_P(b, 1)))
#define HV_FOLD(a) veorq_u8(a, vextq_u8(a, a, 8))
#define HV_SWAP(a) vextq_u8(a, a, 8)
#define HV_SHL64(a) vextq_u8(vdupq_n_u8(0), a, 8)
#define HV_SHR64(a) vextq_u8(a, vdupq_n_u8(0), 8)
#define HV_ADD32(a, b) vreinterpretq_u8_u32(vaddq_u32(vreinterpretq_u32_u8(a), vreinterpretq_u32_u8(b)))
#define HV_CTR(v) vreinterpretq_u8_u32(vsetq_lane_u32((uint32_t)(v), vdupq_n_u32(0), 0))
#define HV_POLY vreinterpretq_u8_u64(vsetq_lane_u64(0xc200000000000000ull, vdupq_n_u64(0), 0))
#define HV_AND(a, b) vandq_u8(a, b)
#define HV_SET64(hi, lo) vreinterpretq_u8_u64(vcombine_u64(vcreate_u64(lo), vcreate_u64(hi)))
#define HV_GET_LO(v) vgetq_lane_u64(vreinterpretq_u64_u8(v), 0)
#define HV_GET_HI(v) vgetq_lane_u64(vreinterpretq_u64_u8(v), 1)
#define HV_DUP32(w) vreinterpretq_u8_u32(vdupq_n_u32(w))
#define HV_GET32(v) vgetq_lane_u32(vreinterpretq_u32_u8(v), 0)
#endif

#ifdef CR_HW
#include "cr_gcm_hw.inc"
#endif

/* ---- ключ и отдельный блок -------------------------------------------------------------------- */

/* Обычная развёртка ключа (FIPS 197, 5.2). Возвращает число раундов. */
static unsigned expand(unsigned char raw[15 * 16], const unsigned char *key, size_t key_n, int hw) {
    const unsigned nk = (unsigned)key_n / 4, nr = nk + 6;
    memcpy(raw, key, key_n);
    uint32_t w = cr_ld32(raw + key_n - 4), rcon = 1;
    /* j = i % nk ведётся счётчиком: деление в цикле — это сорок команд div на MIPS и столько же idiv на x86. */
    for (unsigned i = nk, j = 0; i < 4u * (nr + 1); i++) {
        if (j == 0 || (nk == 8 && j == 4)) {
#ifdef CR_HW
            w = hw ? hw_subword(w) : soft_subword(w);
#else
            (void)hw;
            w = soft_subword(w);
#endif
            if (j == 0) {
                w = cr_ror32(w, 8) ^ rcon;
                rcon = (rcon << 1) ^ (0x11bu & (0u - (rcon >> 7)));
            }
        }
        w ^= cr_ld32(raw + 4 * (i - nk));
        cr_st32(raw + 4 * i, w);
        if (++j == nk) j = 0;
    }
    return nr;
}

int cr_aes_init(struct cr_aes *k, const unsigned char *key, size_t key_n) {
    if (key_n != 16 && key_n != 32) return -1;
    k->hw = 0;
#ifdef CR_HW
    k->hw = !!(cr_cpu() & CR_CPU_AES);
    if (k->hw) { k->nr = (uint8_t)expand(k->rk, key, key_n, 1); return 0; }
#endif
    unsigned char raw[15 * 16];
    k->nr = (uint8_t)expand(raw, key, key_n, 0);
    soft_keys(k, raw);
    cr_wipe(raw, sizeof raw);
    return 0;
}

void cr_aes_enc(const struct cr_aes *k, const unsigned char in[16], unsigned char out[16]) {
#ifdef CR_HW
    if (k->hw) { hw_enc1(k, in, out); return; }
#endif
    unsigned char b[16 * BS_BLOCKS] __attribute__((aligned(16)));
    memset(b, 0, sizeof b);
    memcpy(b, in, 16);
    soft_blocks(k, b);
    memcpy(out, b, 16);
    cr_wipe(b, sizeof b);
}

int cr_aes_dec(const unsigned char *key, size_t key_n, const unsigned char in[16], unsigned char out[16]) {
    unsigned char raw[15 * 16];
    if (key_n != 16 && key_n != 32) return -1;
    const unsigned nr = expand(raw, key, key_n, 0);
    soft_dec(raw, nr, in, out);
    cr_wipe(raw, sizeof raw);
    return 0;
}

/* ---- CTR и GCM -------------------------------------------------------------------------------- */

static void xor_n(unsigned char *out, const unsigned char *in, const unsigned char *g, size_t n) {
    for (; n >= 8; n -= 8, out += 8, in += 8, g += 8) {
        uint64_t a, b;
        memcpy(&a, in, 8); memcpy(&b, g, 8);
        a ^= b;
        memcpy(out, &a, 8);
    }
    while (n--) *out++ = (unsigned char)(*in++ ^ *g++);
}

static void soft_ctr(const struct cr_aes *k, unsigned char ctr[16], const unsigned char *in, unsigned char *out, size_t n) {
    unsigned char g[16 * BS_BLOCKS] __attribute__((aligned(16)));
    uint32_t c = cr_ld32be(ctr + 12);
    while (n) {
        for (int i = 0; i < BS_BLOCKS; i++) { memcpy(g + 16 * i, ctr, 12); cr_st32be(g + 16 * i + 12, c + (uint32_t)i); }
        soft_blocks(k, g);
        size_t m = n < sizeof g ? n : sizeof g;
        xor_n(out, in, g, m);
        in += m; out += m; n -= m;
        c += (uint32_t)((m + 15) / 16);
    }
    cr_st32be(ctr + 12, c);
    cr_wipe(g, sizeof g);
}

void cr_aes_ctr32(const struct cr_aes *k, unsigned char ctr[16], const unsigned char *in, unsigned char *out, size_t blocks) {
#ifdef CR_HW
    if (k->hw) { hw_ctr(k, ctr, in, out, blocks); return; }
#endif
    soft_ctr(k, ctr, in, out, blocks * 16);
}

int cr_gcm_init(struct cr_gcm *g, const unsigned char *key, size_t key_n) {
    unsigned char h[16] = { 0 };
    if (cr_aes_init(&g->aes, key, key_n)) return -1;
    cr_aes_enc(&g->aes, h, h);
    g->wide = 0;
#ifdef CR_HW
    if (g->aes.hw) {
        hw_setup(g, h);
        g->wide = !!(cr_cpu() & CR_CPU_VAES);
    } else
#endif
        cr_ghash_setup(g->h, h);
    cr_wipe(h, sizeof h);
    return 0;
}

/* Программный GCM: гамма и GHASH порциями, чтобы данные второго прохода ещё лежали в кэше. */
#define SOFT_CHUNK 4096

static void ghash_pad(const struct cr_gcm *g, unsigned char y[16], const unsigned char *p, size_t n) {
    cr_ghash_blocks(g->h, y, p, n / 16);
    if (n & 15) {
        unsigned char b[16] = { 0 };
        memcpy(b, p + (n & ~(size_t)15), n & 15);
        cr_ghash_blocks(g->h, y, b, 1);
    }
}

/* Первая порция гаммы: блок счётчика 1 — маска тега, остальные сразу идут на данные (короткие пакеты QUIC и
 * записи TLS в полсотни байт обходятся одним проходом). */
static size_t soft_first(const struct cr_gcm *g, const unsigned char iv[12], unsigned char ks[16 * BS_BLOCKS], unsigned char ctr[16]) {
    for (int i = 0; i < BS_BLOCKS; i++) { memcpy(ks + 16 * i, iv, 12); cr_st32be(ks + 16 * i + 12, 1u + (uint32_t)i); }
    memcpy(ctr, iv, 12);
    cr_st32be(ctr + 12, 1u + BS_BLOCKS);
    soft_blocks(&g->aes, ks);
    return 16 * (BS_BLOCKS - 1);
}

static void soft_tag(const struct cr_gcm *g, unsigned char y[16], const unsigned char mask[16], size_t aad_n, size_t n) {
    unsigned char b[16];
    cr_st64be(b, (uint64_t)aad_n << 3);
    cr_st64be(b + 8, (uint64_t)n << 3);
    cr_ghash_blocks(g->h, y, b, 1);
    xor_n(y, y, mask, 16);
}

static void soft_gcm(const struct cr_gcm *g, const unsigned char iv[12], const void *aad, size_t aad_n,
                     const unsigned char *in, unsigned char *out, size_t n, unsigned char y[16], const unsigned char *want, int *bad) {
    unsigned char ks[16 * BS_BLOCKS] __attribute__((aligned(16))), ctr[16];
    size_t head = soft_first(g, iv, ks, ctr);
    if (head > n) head = n;
    memset(y, 0, 16);
    ghash_pad(g, y, aad, aad_n);
    if (want) {
        /* Расшифровка: сначала тег по шифртексту, данные — только если он верен. */
        ghash_pad(g, y, in, n);
        soft_tag(g, y, ks, aad_n, n);
        *bad = (int)cr_verdict(cr_diff(y, want, 16));
        if (!*bad) {
            xor_n(out, in, ks + 16, head);
            soft_ctr(&g->aes, ctr, in + head, out + head, n - head);
        }
    } else {
        xor_n(out, in, ks + 16, head);
        ghash_pad(g, y, out, head);
        for (size_t off = head; off < n;) {
            size_t m = n - off < SOFT_CHUNK ? n - off : SOFT_CHUNK;
            soft_ctr(&g->aes, ctr, in + off, out + off, m);
            ghash_pad(g, y, out + off, m);
            off += m;
        }
        soft_tag(g, y, ks, aad_n, n);
    }
    cr_wipe(ks, sizeof ks);
}

void cr_gcm_seal(const struct cr_gcm *g, const unsigned char iv[12], const void *aad, size_t aad_n,
                 const unsigned char *in, unsigned char *out, size_t n, unsigned char tag[16]) {
    unsigned char j0[16], y[16];
    memcpy(j0, iv, 12);
    cr_st32be(j0 + 12, 1);
#ifdef CR_HW
    if (g->aes.hw) hw_gcm(g, j0, aad, aad_n, in, out, n, y, 1); else
#endif
        soft_gcm(g, iv, aad, aad_n, in, out, n, y, NULL, NULL);
    memcpy(tag, y, 16);
}

int cr_gcm_open(const struct cr_gcm *g, const unsigned char iv[12], const void *aad, size_t aad_n,
                const unsigned char *in, unsigned char *out, size_t n, const unsigned char tag[16]) {
    unsigned char j0[16], y[16];
    int bad;
    memcpy(j0, iv, 12);
    cr_st32be(j0 + 12, 1);
#ifdef CR_HW
    if (g->aes.hw) {
        /* Один проход: гамма и GHASH вперемежку. Тег известен в конце, поэтому при расхождении выход затирается. */
        hw_gcm(g, j0, aad, aad_n, in, out, n, y, 0);
        bad = (int)cr_verdict(cr_diff(y, tag, 16));
    } else
#endif
        soft_gcm(g, iv, aad, aad_n, in, out, n, y, tag, &bad);
    cr_wipe(y, sizeof y);
    if (bad) { if (n) cr_wipe(out, n); return -1; }
    return 0;
}
