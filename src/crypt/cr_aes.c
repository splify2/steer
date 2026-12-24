/* AES-128/256: развёртка ключа, блок в обе стороны, гамма CTR, режим GCM (FIPS 197, SP 800-38D).
 *
 * ДВА ПУТИ, ОБА ПОСТОЯННОГО ВРЕМЕНИ.
 *   Аппаратный — AES-NI + PCLMULQDQ (x86_64) и расширение Crypto (aarch64): cr_gcm_hw.inc, выбор по cr_cpu.
 *   Программный — битовые плоскости (cr_aes_bs.inc): два блока за раз на 32-битных словах (mips, armv7 без NEON),
 *   четыре на 64-битных, восемь на NEON (armv7 с NEON и aarch64 без Crypto — Raspberry Pi 4). Табличного AES
 *   здесь нет: выборка по секрету видна соседу по кэшу, а на роутере общий кэш у сетевого стека и всего прочего.
 *
 * В контексте лежат только обычные ключи раундов; плоскости ключа считаются по ходу. Развёрнутые плоскости
 * не влезли бы в отведённое под контекст место (SC_AEAD_CTX_SIZE) и стоили бы памяти каждому соединению. */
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

/* 32 бита, два блока. Байт r слова — строка r; в байте биты 2c и 2c+1 — столбец c первого и второго блока. */
#define W uint32_t
#define BS_PRE bs32_
#define BS_MASK(m) (0x01010101u * (m))
#define BS_ROT1(x) cr_ror32(x, 8)
#define BS_ROT2(x) cr_ror32(x, 16)
CR_INLINE uint32_t bs32_sr(uint32_t x) {
    return (x & 0x000000ffu) | ((x >> 2) & 0x00003f00u) | ((x << 6) & 0x0000c000u) |
           ((x >> 4) & 0x000f0000u) | ((x << 4) & 0x00f00000u) | ((x >> 6) & 0x03000000u) | ((x << 2) & 0xfc000000u);
}
#define BS_SR bs32_sr
CR_INLINE void bs32_ortho(uint32_t q[8]);
CR_INLINE void bs32_key(uint32_t q[8], const unsigned char *rk) {
    for (int c = 0; c < 4; c++) q[2 * c] = q[2 * c + 1] = cr_ld32(rk + 4 * c);
    bs32_ortho(q);
}
#include "cr_aes_bs.inc"
#undef W
#undef BS_PRE
#undef BS_MASK
#undef BS_ROT1
#undef BS_ROT2
#undef BS_SR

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
#define BS_ROT2(x) vreinterpretq_u8_u16(vrev32q_u16(vreinterpretq_u16_u8(x)))
#define BS_ROT1(x) bsv_tbl(x, v_rot1)
#define BS_SR(x) bsv_tbl(x, v_sr)
static const uint8_t bsv_i_sr[16] = { 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11 };
static const uint8_t bsv_i_rot1[16] = { 1, 2, 3, 0, 5, 6, 7, 4, 9, 10, 11, 8, 13, 14, 15, 12 };
CR_INLINE void bsv_key(uint8x16_t q[8], const unsigned char *rk) {
    const uint8x16_t k = vld1q_u8(rk);
    for (int i = 0; i < 8; i++) q[i] = vtstq_u8(k, vdupq_n_u8((uint8_t)(1u << i)));
}
#define v_sr vld1q_u8(bsv_i_sr)
#define v_rot1 vld1q_u8(bsv_i_rot1)
#include "cr_aes_bs.inc"
static void soft_blocks(const struct cr_aes *k, unsigned char *b) {     /* восемь блоков на месте */
    uint8x16_t q[8];
    for (int i = 0; i < 8; i++) q[i] = vld1q_u8(b + 16 * i);
    bsv_enc(k, q);
    for (int i = 0; i < 8; i++) vst1q_u8(b + 16 * i, q[i]);
}
#elif defined(CR_64)
#define BS_BLOCKS 4
/* 64 бита, четыре блока: 16 бит слова — строка, в ней 4 бита на столбец, по биту на блок. */
#define W uint64_t
#define BS_PRE bs64_
#define BS_MASK(m) (0x0101010101010101ull * (m))
#define BS_ROT1(x) cr_ror64(x, 16)
#define BS_ROT2(x) cr_ror64(x, 32)
CR_INLINE uint64_t bs64_sr(uint64_t x) {
    return (x & 0x000000000000ffffull) | ((x >> 4) & 0x000000000fff0000ull) | ((x << 12) & 0x00000000f0000000ull) |
           ((x >> 8) & 0x000000ff00000000ull) | ((x << 8) & 0x0000ff0000000000ull) |
           ((x >> 12) & 0x000f000000000000ull) | ((x << 4) & 0xfff0000000000000ull);
}
#define BS_SR bs64_sr
CR_INLINE uint64_t spread(uint32_t x) {
    uint64_t v = (x | (uint64_t)x << 16) & 0x0000ffff0000ffffull;
    return (v | v << 8) & 0x00ff00ff00ff00ffull;
}
CR_INLINE uint32_t gather(uint64_t v) {
    v &= 0x00ff00ff00ff00ffull;
    v = (v | v >> 8) & 0x0000ffff0000ffffull;
    return (uint32_t)(v | v >> 16);
}
CR_INLINE void bs64_ortho(uint64_t q[8]);
CR_INLINE void bs64_key(uint64_t q[8], const unsigned char *rk) {
    const uint64_t e = spread(cr_ld32(rk)) | spread(cr_ld32(rk + 8)) << 8;
    const uint64_t o = spread(cr_ld32(rk + 4)) | spread(cr_ld32(rk + 12)) << 8;
    for (int i = 0; i < 4; i++) { q[i] = e; q[i + 4] = o; }
    bs64_ortho(q);
}
#include "cr_aes_bs.inc"
static void soft_blocks(const struct cr_aes *k, unsigned char *b) {
    uint64_t q[8];
    for (int i = 0; i < 4; i++) {
        const unsigned char *p = b + 16 * i;
        q[i] = spread(cr_ld32(p)) | spread(cr_ld32(p + 8)) << 8;
        q[i + 4] = spread(cr_ld32(p + 4)) | spread(cr_ld32(p + 12)) << 8;
    }
    bs64_enc(k, q);
    for (int i = 0; i < 4; i++) {
        unsigned char *p = b + 16 * i;
        cr_st32(p, gather(q[i]));
        cr_st32(p + 8, gather(q[i] >> 8));
        cr_st32(p + 4, gather(q[i + 4]));
        cr_st32(p + 12, gather(q[i + 4] >> 8));
    }
}
#else
#define BS_BLOCKS 2
static void soft_blocks(const struct cr_aes *k, unsigned char *b) {
    uint32_t q[8];
    for (int c = 0; c < 4; c++) { q[2 * c] = cr_ld32(b + 4 * c); q[2 * c + 1] = cr_ld32(b + 16 + 4 * c); }
    bs32_enc(k, q);
    for (int c = 0; c < 4; c++) { cr_st32(b + 4 * c, q[2 * c]); cr_st32(b + 16 + 4 * c, q[2 * c + 1]); }
}
#endif

static uint32_t soft_subword(uint32_t x) {
    uint32_t q[8] = { x };
    bs32_ortho(q);
    bs32_sbox(q);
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

static uint32_t inv_sr(uint32_t x) {
    return (x & 0x000000ffu) | ((x & 0x00003f00u) << 2) | ((x & 0x0000c000u) >> 6) | ((x & 0x000f0000u) << 4) |
           ((x & 0x00f00000u) >> 4) | ((x & 0x03000000u) << 6) | ((x & 0xfc000000u) >> 2);
}

static void soft_dec(const struct cr_aes *k, const unsigned char in[16], unsigned char out[16]) {
    uint32_t q[8], rk[8];
    for (int c = 0; c < 4; c++) { q[2 * c] = cr_ld32(in + 4 * c); q[2 * c + 1] = 0; }
    bs32_ortho(q);
    bs32_key(rk, k->rk + 16 * k->nr);
    for (int i = 0; i < 8; i++) q[i] ^= rk[i];
    for (unsigned r = k->nr; r-- > 0;) {
        for (int i = 0; i < 8; i++) q[i] = inv_sr(q[i]);
        inv_affine(q);
        bs32_sbox(q);
        inv_affine(q);
        bs32_key(rk, k->rk + 16 * r);
        for (int i = 0; i < 8; i++) q[i] ^= rk[i];
        if (!r) break;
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
    bs32_ortho(q);
    for (int c = 0; c < 4; c++) cr_st32(out + 4 * c, q[2 * c]);
    cr_wipe(q, sizeof q);
    cr_wipe(rk, sizeof rk);
}

/* ---- аппаратный AES --------------------------------------------------------------------------- */

#if defined(__x86_64__)
#define CR_HW 1
#define HW_FN __attribute__((target("aes,pclmul,ssse3,avx")))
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
#endif

#ifdef CR_HW
#include "cr_gcm_hw.inc"
#endif

/* ---- ключ и отдельный блок -------------------------------------------------------------------- */

int cr_aes_init(struct cr_aes *k, const unsigned char *key, size_t key_n) {
    if (key_n != 16 && key_n != 32) return -1;
    const unsigned nk = (unsigned)key_n / 4;
    k->nr = (uint8_t)(nk + 6);
    k->hw = 0;
#ifdef CR_HW
    k->hw = !!(cr_cpu() & CR_CPU_AES);
#endif
    memcpy(k->rk, key, key_n);
    uint32_t w = cr_ld32(k->rk + key_n - 4), rcon = 1;
    for (unsigned i = nk; i < 4u * (k->nr + 1); i++) {
        if (i % nk == 0 || (nk == 8 && i % nk == 4)) {
#ifdef CR_HW
            w = k->hw ? hw_subword(w) : soft_subword(w);
#else
            w = soft_subword(w);
#endif
            if (i % nk == 0) {
                w = cr_ror32(w, 8) ^ rcon;
                rcon = (rcon << 1) ^ (0x11bu & (0u - (rcon >> 7)));
            }
        }
        w ^= cr_ld32(k->rk + 4 * (i - nk));
        cr_st32(k->rk + 4 * i, w);
    }
    return 0;
}

void cr_aes_enc(const struct cr_aes *k, const unsigned char in[16], unsigned char out[16]) {
#ifdef CR_HW
    if (k->hw) { hw_enc1(k, in, out); return; }
#endif
    uint32_t q[8];
    for (int c = 0; c < 4; c++) { q[2 * c] = cr_ld32(in + 4 * c); q[2 * c + 1] = 0; }
    bs32_enc(k, q);
    for (int c = 0; c < 4; c++) cr_st32(out + 4 * c, q[2 * c]);
}

void cr_aes_dec(const struct cr_aes *k, const unsigned char in[16], unsigned char out[16]) { soft_dec(k, in, out); }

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
