/* ChaCha20, Poly1305 и AEAD из них (RFC 8439), HChaCha20 для XChaCha20 (draft-irtf-cfrg-xchacha).
 *
 * ChaCha20 векторный — на SSE2 и NEON по четыре блока, на AVX2 по восемь (выбор во время работы); остаток и
 * процессоры без векторов (mips, armv7 без NEON) — по блоку. Данные читаются словами через cr_ld32, то есть
 * невыровненный буфер (запись TLS со сдвигом на 5 байт заголовка) не требует копии: на MIPS это lwl/lwr.
 *
 * Poly1305 — на 64 битах три слова по основанию 2^64, на 32 — src/lib/poly1305_32.h (multu/maddu на MIPS).
 * Все операции — сложения, повороты и умножения фиксированного вида: время от секретов не зависит. */
#include "cr.h"
#include "../lib/poly1305_32.h"
#if defined(__x86_64__)
#include <immintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

/* ---- ChaCha20 --------------------------------------------------------------------------------- */

#define QR(a, b, c, d) do { \
    a += b; d = cr_rol32(d ^ a, 16); c += d; b = cr_rol32(b ^ c, 12); \
    a += b; d = cr_rol32(d ^ a, 8);  c += d; b = cr_rol32(b ^ c, 7); } while (0)

static void rounds20(uint32_t x[16]) {
    uint32_t x0 = x[0], x1 = x[1], x2 = x[2], x3 = x[3], x4 = x[4], x5 = x[5], x6 = x[6], x7 = x[7];
    uint32_t x8 = x[8], x9 = x[9], x10 = x[10], x11 = x[11], x12 = x[12], x13 = x[13], x14 = x[14], x15 = x[15];
    for (int i = 0; i < 10; i++) {
        QR(x0, x4, x8, x12); QR(x1, x5, x9, x13); QR(x2, x6, x10, x14); QR(x3, x7, x11, x15);
        QR(x0, x5, x10, x15); QR(x1, x6, x11, x12); QR(x2, x7, x8, x13); QR(x3, x4, x9, x14);
    }
    x[0] = x0; x[1] = x1; x[2] = x2; x[3] = x3; x[4] = x4; x[5] = x5; x[6] = x6; x[7] = x7;
    x[8] = x8; x[9] = x9; x[10] = x10; x[11] = x11; x[12] = x12; x[13] = x13; x[14] = x14; x[15] = x15;
}

static void init_state(uint32_t st[16], const unsigned char key[32]) {
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) st[4 + i] = cr_ld32(key + 4 * i);
}

#if defined(__x86_64__)
#define V v4su
typedef uint32_t v4su __attribute__((vector_size(16)));
typedef uint32_t v8su __attribute__((vector_size(32)));
#define VN 4
#define VSET(v) ((v4su)_mm_set1_epi32((int)(v)))
#define VIOTA ((v4su){ 0, 1, 2, 3 })
#define VROT(v, n) ((v) << (n) | (v) >> (32 - (n)))
#define VROT16(v) ((v4su)_mm_shufflehi_epi16(_mm_shufflelo_epi16((__m128i)(v), 0xb1), 0xb1))
#define VROT8(v) VROT(v, 8)
#define VFN static void chacha_v4
#define OUT4(off, a, b, c, d) do { \
        const __m128i p_ = _mm_unpacklo_epi32((__m128i)(a), (__m128i)(b)), q_ = _mm_unpacklo_epi32((__m128i)(c), (__m128i)(d)); \
        const __m128i r_ = _mm_unpackhi_epi32((__m128i)(a), (__m128i)(b)), t_ = _mm_unpackhi_epi32((__m128i)(c), (__m128i)(d)); \
        const __m128i o_[4] = { _mm_unpacklo_epi64(p_, q_), _mm_unpackhi_epi64(p_, q_), _mm_unpacklo_epi64(r_, t_), _mm_unpackhi_epi64(r_, t_) }; \
        for (int j_ = 0; j_ < 4; j_++) \
            _mm_storeu_si128((__m128i *)(out + 64 * j_ + (off)), _mm_xor_si128(o_[j_], _mm_loadu_si128((const __m128i *)(in + 64 * j_ + (off))))); \
    } while (0)
#define VOUT(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) \
        OUT4(0, a, b, c, d); OUT4(16, e, f, g, h); OUT4(32, i, j, k, l); OUT4(48, m, n, o, p);
#include "cr_chacha_vec.inc"
#undef V
#undef VN
#undef VSET
#undef VIOTA
#undef VROT16
#undef VROT8
#undef VFN
#undef VOUT
#undef OUT4
#define V v8su
#define VN 8
#define VSET(v) ((v8su)_mm256_set1_epi32((int)(v)))
#define VIOTA ((v8su){ 0, 1, 2, 3, 4, 5, 6, 7 })
#define VROT16(v) ((v8su)_mm256_shuffle_epi8((__m256i)(v), rot16))
#define VROT8(v) ((v8su)_mm256_shuffle_epi8((__m256i)(v), rot8))
#define rot16 _mm256_set_epi8(13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2, 13, 12, 15, 14, 9, 8, 11, 10, 5, 4, 7, 6, 1, 0, 3, 2)
#define rot8 _mm256_set_epi8(14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3, 14, 13, 12, 15, 10, 9, 8, 11, 6, 5, 4, 7, 2, 1, 0, 3)
#define VFN __attribute__((target("avx2"))) static void chacha_v8
/* Четвёрки слов транспонируются внутри 128-битных половин, половины сводятся в строки по 32 байта. */
#define TR4(o_, a, b, c, d) \
        { const __m256i p_ = _mm256_unpacklo_epi32((__m256i)(a), (__m256i)(b)), q_ = _mm256_unpacklo_epi32((__m256i)(c), (__m256i)(d)); \
          const __m256i r_ = _mm256_unpackhi_epi32((__m256i)(a), (__m256i)(b)), t_ = _mm256_unpackhi_epi32((__m256i)(c), (__m256i)(d)); \
          o_[0] = _mm256_unpacklo_epi64(p_, q_); o_[1] = _mm256_unpackhi_epi64(p_, q_); \
          o_[2] = _mm256_unpacklo_epi64(r_, t_); o_[3] = _mm256_unpackhi_epi64(r_, t_); }
#define XST(off, v) _mm256_storeu_si256((__m256i *)(out + (off)), _mm256_xor_si256(v, _mm256_loadu_si256((const __m256i *)(in + (off)))))
#define OUT8(off, a, b, c, d, e, f, g, h) do { \
        __m256i u_[4], w_[4]; \
        TR4(u_, a, b, c, d) TR4(w_, e, f, g, h) \
        for (int j_ = 0; j_ < 4; j_++) { \
            XST(64 * j_ + (off), _mm256_permute2x128_si256(u_[j_], w_[j_], 0x20)); \
            XST(64 * j_ + 256 + (off), _mm256_permute2x128_si256(u_[j_], w_[j_], 0x31)); \
        } } while (0)
#define VOUT(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) OUT8(0, a, b, c, d, e, f, g, h); OUT8(32, i, j, k, l, m, n, o, p);
#include "cr_chacha_vec.inc"
#elif defined(__ARM_NEON)
#define V uint32x4_t
#define VN 4
#define VSET(v) vdupq_n_u32(v)
static const uint32_t iota4[4] = { 0, 1, 2, 3 };
#define VIOTA vld1q_u32(iota4)
#define VROT(v, n) vsriq_n_u32(vshlq_n_u32(v, n), v, 32 - (n))
#define VROT16(v) vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)))
#if defined(__aarch64__)
static const uint8_t rot8_i[16] = { 3, 0, 1, 2, 7, 4, 5, 6, 11, 8, 9, 10, 15, 12, 13, 14 };
#define VROT8(v) vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), vld1q_u8(rot8_i)))
#else
#define VROT8(v) VROT(v, 8)
#endif
#define VFN static void chacha_v4
#define OUT4(off, a, b, c, d) do { \
        const uint32x4x2_t p_ = vtrnq_u32(a, b), q_ = vtrnq_u32(c, d); \
        const uint32x4_t o_[4] = { vcombine_u32(vget_low_u32(p_.val[0]), vget_low_u32(q_.val[0])), \
            vcombine_u32(vget_low_u32(p_.val[1]), vget_low_u32(q_.val[1])), \
            vcombine_u32(vget_high_u32(p_.val[0]), vget_high_u32(q_.val[0])), \
            vcombine_u32(vget_high_u32(p_.val[1]), vget_high_u32(q_.val[1])) }; \
        for (int j_ = 0; j_ < 4; j_++) \
            vst1q_u8(out + 64 * j_ + (off), veorq_u8(vreinterpretq_u8_u32(o_[j_]), vld1q_u8(in + 64 * j_ + (off)))); \
    } while (0)
#define VOUT(a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p) \
        OUT4(0, a, b, c, d); OUT4(16, e, f, g, h); OUT4(32, i, j, k, l); OUT4(48, m, n, o, p);
#include "cr_chacha_vec.inc"
#endif

#if defined(__x86_64__) || defined(__ARM_NEON)
/* Два блока по строкам состояния (четыре 128-битных регистра на блок): блоки st[12] и st[12]+1. Короткой записи
 * AEAD нужны ровно они — ключ Poly1305 и до 64 байт данных, — а четыре блока по столбцам (chacha_v4) стоят вдвое
 * больше команд. Записи до 64 байт — это подтверждения QUIC и TCP внутри туннеля, каждая вторая запись потока. */
#if defined(__x86_64__)
typedef __m128i crow;
#define RW_LD(p) _mm_loadu_si128((const __m128i *)(p))
#define RW_ST(p, v) _mm_storeu_si128((__m128i *)(p), v)
#define RW_ADD(a, b) _mm_add_epi32(a, b)
#define RW_XOR(a, b) _mm_xor_si128(a, b)
#define RW_ROT(v, n) _mm_or_si128(_mm_slli_epi32(v, n), _mm_srli_epi32(v, 32 - (n)))
#define RW_ROT16(v) _mm_shufflehi_epi16(_mm_shufflelo_epi16(v, 0xb1), 0xb1)
#define RW_ROT8(v) RW_ROT(v, 8)
#define RW_SH1(v) _mm_shuffle_epi32(v, 0x39)
#define RW_SH2(v) _mm_shuffle_epi32(v, 0x4e)
#define RW_SH3(v) _mm_shuffle_epi32(v, 0x93)
#define RW_ONE _mm_set_epi32(0, 0, 0, 1)
#else
typedef uint32x4_t crow;
#define RW_LD(p) vld1q_u32(p)
#define RW_ST(p, v) vst1q_u8(p, vreinterpretq_u8_u32(v))
#define RW_ADD(a, b) vaddq_u32(a, b)
#define RW_XOR(a, b) veorq_u32(a, b)
#define RW_ROT(v, n) vsriq_n_u32(vshlq_n_u32(v, n), v, 32 - (n))
#define RW_ROT16(v) vreinterpretq_u32_u16(vrev32q_u16(vreinterpretq_u16_u32(v)))
#if defined(__aarch64__)
#define RW_ROT8(v) vreinterpretq_u32_u8(vqtbl1q_u8(vreinterpretq_u8_u32(v), vld1q_u8(rot8_i)))
#else
#define RW_ROT8(v) RW_ROT(v, 8)
#endif
#define RW_SH1(v) vextq_u32(v, v, 1)
#define RW_SH2(v) vextq_u32(v, v, 2)
#define RW_SH3(v) vextq_u32(v, v, 3)
static const uint32_t rw_one[4] = { 1, 0, 0, 0 };
#define RW_ONE vld1q_u32(rw_one)
#endif
static void chacha_head2(const uint32_t st[16], unsigned char out[128]) {
    const crow sa = RW_LD(st), sb = RW_LD(st + 4), sc = RW_LD(st + 8), sd = RW_LD(st + 12), se = RW_ADD(sd, RW_ONE);
    crow a0 = sa, b0 = sb, c0 = sc, d0 = sd, a1 = sa, b1 = sb, c1 = sc, d1 = se;
#define RW_HALF(a, b, c, d) \
        a = RW_ADD(a, b); d = RW_XOR(d, a); d = RW_ROT16(d); c = RW_ADD(c, d); b = RW_XOR(b, c); b = RW_ROT(b, 12); \
        a = RW_ADD(a, b); d = RW_XOR(d, a); d = RW_ROT8(d);  c = RW_ADD(c, d); b = RW_XOR(b, c); b = RW_ROT(b, 7);
    for (int i = 0; i < 10; i++) {
        RW_HALF(a0, b0, c0, d0) RW_HALF(a1, b1, c1, d1)
        b0 = RW_SH1(b0); c0 = RW_SH2(c0); d0 = RW_SH3(d0); b1 = RW_SH1(b1); c1 = RW_SH2(c1); d1 = RW_SH3(d1);
        RW_HALF(a0, b0, c0, d0) RW_HALF(a1, b1, c1, d1)
        b0 = RW_SH3(b0); c0 = RW_SH2(c0); d0 = RW_SH1(d0); b1 = RW_SH3(b1); c1 = RW_SH2(c1); d1 = RW_SH1(d1);
    }
#undef RW_HALF
    RW_ST(out, RW_ADD(a0, sa)); RW_ST(out + 16, RW_ADD(b0, sb)); RW_ST(out + 32, RW_ADD(c0, sc)); RW_ST(out + 48, RW_ADD(d0, sd));
    RW_ST(out + 64, RW_ADD(a1, sa)); RW_ST(out + 80, RW_ADD(b1, sb)); RW_ST(out + 96, RW_ADD(c1, sc)); RW_ST(out + 112, RW_ADD(d1, se));
}
#endif

/* n байт поверх гаммы; st[12] — счётчик, продвигается. */
static void chacha_xor(uint32_t st[16], const unsigned char *in, unsigned char *out, size_t n) {
#if defined(__x86_64__)
    if (n >= 512 && (cr_cpu() & CR_CPU_AVX2)) {
        const size_t b = n / 512;
        chacha_v8(st, in, out, b);
        st[12] += (uint32_t)(8 * b);
        in += 512 * b; out += 512 * b; n -= 512 * b;
    }
#endif
#if defined(__x86_64__) || defined(__ARM_NEON)
    if (n >= 256) {
        const size_t b = n / 256;
        chacha_v4(st, in, out, b);
        st[12] += (uint32_t)(4 * b);
        in += 256 * b; out += 256 * b; n -= 256 * b;
    }
    if (n > 64) {                       /* два-четыре блока одной порцией дешевле, чем по одному */
        unsigned char t[256] __attribute__((aligned(16)));
        memcpy(t, in, n);
        memset(t + n, 0, sizeof t - n);
        chacha_v4(st, t, t, 1);
        st[12] += (uint32_t)((n + 63) / 64);
        memcpy(out, t, n);
        cr_wipe(t, sizeof t);
        return;
    }
#endif
    while (n) {
        uint32_t x[16];
        memcpy(x, st, 64);
        rounds20(x);
        for (int i = 0; i < 16; i++) x[i] += st[i];
        st[12]++;
        if (n >= 64) {
#if defined(__mips__)
            if (!(((uintptr_t)in | (uintptr_t)out) & 3))        /* lw и sw вместо пар lwl/lwr и swl/swr */
                for (int i = 0; i < 16; i++) {
                    uint32_t w;
                    memcpy(&w, __builtin_assume_aligned(in + 4 * i, 4), 4);
                    w ^= cr_le32(x[i]);
                    memcpy(__builtin_assume_aligned(out + 4 * i, 4), &w, 4);
                }
            else
#endif
            for (int i = 0; i < 16; i++) cr_st32(out + 4 * i, cr_ld32(in + 4 * i) ^ x[i]);
            in += 64; out += 64; n -= 64;
        } else {
            for (size_t i = 0; i < n; i++) out[i] = (unsigned char)(in[i] ^ (unsigned char)(x[i >> 2] >> (8 * (i & 3))));
            n = 0;
        }
        if (!n) cr_wipe(x, sizeof x);
    }
}

void cr_chacha20(const unsigned char key[32], uint32_t ctr, const unsigned char nonce[12],
                 const unsigned char *in, unsigned char *out, size_t n) {
    uint32_t st[16];
    init_state(st, key);
    st[12] = ctr;
    for (int i = 0; i < 3; i++) st[13 + i] = cr_ld32(nonce + 4 * i);
    chacha_xor(st, in, out, n);
    cr_wipe(st, sizeof st);
}

void cr_hchacha20(unsigned char out[32], const unsigned char key[32], const unsigned char nonce[16]) {
    uint32_t x[16];
    init_state(x, key);
    for (int i = 0; i < 4; i++) x[12 + i] = cr_ld32(nonce + 4 * i);
    rounds20(x);
    for (int i = 0; i < 4; i++) { cr_st32(out + 4 * i, x[i]); cr_st32(out + 16 + 4 * i, x[12 + i]); }
    cr_wipe(x, sizeof x);
}

/* ---- Poly1305 --------------------------------------------------------------------------------- */

#ifdef CR_64
/* h = h0 + 2^64*h1 + 2^128*h2, r клампован: r1 кратно 4, поэтому 5/4*r1 = r1 + (r1 >> 2) без остатка. */
struct poly { uint64_t r0, r1, s1, h0, h1, h2, p0, p1; };

static void poly_init(struct poly *p, const unsigned char k[32]) {
    p->r0 = cr_ld64(k) & 0x0ffffffc0fffffffull;
    p->r1 = cr_ld64(k + 8) & 0x0ffffffc0ffffffcull;
    p->s1 = p->r1 + (p->r1 >> 2);
    p->p0 = cr_ld64(k + 16);
    p->p1 = cr_ld64(k + 24);
    p->h0 = p->h1 = p->h2 = 0;
}

static void poly_blocks(struct poly *p, const unsigned char *m, size_t nb) {
    const uint64_t r0 = p->r0, r1 = p->r1, s1 = p->s1;
    uint64_t h0 = p->h0, h1 = p->h1, h2 = p->h2;
    while (nb--) {
        cr_u128 t = (cr_u128)h0 + cr_ld64(m);
        h0 = (uint64_t)t;
        t = (cr_u128)h1 + cr_ld64(m + 8) + (uint64_t)(t >> 64);
        h1 = (uint64_t)t;
        h2 += (uint64_t)(t >> 64) + 1;
        m += 16;
        const cr_u128 d0 = (cr_u128)h0 * r0 + (cr_u128)h1 * s1;
        cr_u128 d1 = (cr_u128)h0 * r1 + (cr_u128)h1 * r0 + h2 * s1;     /* h2 <= 7, s1 < 2^61 */
        h2 *= r0;
        h0 = (uint64_t)d0;
        d1 += (uint64_t)(d0 >> 64);
        h1 = (uint64_t)d1;
        h2 += (uint64_t)(d1 >> 64);
        /* 2^130 = 5 (mod p) */
        const uint64_t c = (h2 >> 2) + (h2 & ~3ull);
        h2 &= 3;
        t = (cr_u128)h0 + c;
        h0 = (uint64_t)t;
        t = (cr_u128)h1 + (uint64_t)(t >> 64);
        h1 = (uint64_t)t;
        h2 += (uint64_t)(t >> 64);
    }
    p->h0 = h0; p->h1 = h1; p->h2 = h2;
}

static void poly_final(struct poly *p, unsigned char tag[16]) {
    /* h - p >= 0 <=> h + 5 >= 2^130 */
    cr_u128 t = (cr_u128)p->h0 + 5;
    const uint64_t g0 = (uint64_t)t;
    t = (cr_u128)p->h1 + (uint64_t)(t >> 64);
    const uint64_t g1 = (uint64_t)t;
    const uint64_t mask = 0 - (((uint64_t)(t >> 64) + p->h2) >> 2);
    t = (cr_u128)((p->h0 & ~mask) | (g0 & mask)) + p->p0;
    cr_st64(tag, (uint64_t)t);
    cr_st64(tag + 8, ((p->h1 & ~mask) | (g1 & mask)) + p->p1 + (uint64_t)(t >> 64));
    cr_wipe(p, sizeof *p);
}
#else
#define poly sp32
#define poly_init sp32_init
#define poly_blocks(p, m, nb) sp32_blocks(p, m, nb, 1)
static void poly_final(struct sp32 *p, unsigned char tag[16]) { sp32_final(p, tag); cr_wipe(p, sizeof *p); }
#endif

/* Кусок сообщения, дополненный нулями до 16 байт, как требует AEAD. */
static void poly_pad(struct poly *p, const unsigned char *m, size_t n) {
    poly_blocks(p, m, n / 16);
    if (n & 15) {
        unsigned char b[16] = { 0 };
        memcpy(b, m + (n & ~(size_t)15), n & 15);
        poly_blocks(p, b, 1);
    }
}

/* ---- AEAD ------------------------------------------------------------------------------------- */

/* Порция одного прохода: гамма и Poly1305 идут по одним и тем же строкам кэша L1. */
#define CP_CHUNK 4096
/* Гамма первого вызова: блок 0 — ключ Poly1305 (остаток блока по RFC выбрасывается), остальное — на начало
 * данных. С векторами четыре блока стоят как один. */
#if defined(__x86_64__) || defined(__ARM_NEON)
#define CP_HEAD 256
#else
#define CP_HEAD 64
#endif

/* first — сколько байт данных должна покрыть гамма head + 64. Возвращает, сколько она покрывает. */
static size_t cp_begin(uint32_t st[16], struct poly *p, const unsigned char key[32], const unsigned char nonce[12],
                       const void *aad, size_t aad_n, unsigned char *head, size_t first) {
    size_t got = CP_HEAD - 64;
    init_state(st, key);
    st[12] = 0;
    for (int i = 0; i < 3; i++) st[13 + i] = cr_ld32(nonce + 4 * i);
#if defined(__x86_64__) || defined(__ARM_NEON)
    if (first <= 64) {
        chacha_head2(st, head);
        got = 64;
    } else
#endif
    {
        (void)first;
        memset(head, 0, CP_HEAD);
        chacha_xor(st, head, head, CP_HEAD);
    }
    st[12] = (uint32_t)(got / 64 + 1);
    poly_init(p, head);
    if (aad_n) poly_pad(p, aad, aad_n);
    return got;
}

static void cp_end(uint32_t st[16], struct poly *p, size_t aad_n, size_t n, unsigned char tag[16]) {
    unsigned char b[16];
    cr_st64(b, aad_n);
    cr_st64(b + 8, n);
    poly_blocks(p, b, 1);
    poly_final(p, tag);
    cr_wipe(st, 64);
}

static void xor_head(unsigned char *out, const unsigned char *in, const unsigned char *g, size_t n) {
    for (; n >= 8; n -= 8, out += 8, in += 8, g += 8) {     /* словами: побайтный цикл gcc -O2 не векторизует */
        uint64_t a, b;
        memcpy(&a, in, 8); memcpy(&b, g, 8);
        a ^= b;
        memcpy(out, &a, 8);
    }
    for (size_t i = 0; i < n; i++) out[i] = (unsigned char)(in[i] ^ g[i]);
}

void cr_chapoly_seal(const unsigned char key[32], const unsigned char nonce[12], const void *aad, size_t aad_n,
                     const unsigned char *in, unsigned char *out, size_t n, unsigned char tag[16]) {
    uint32_t st[16];
    struct poly p;
    unsigned char head[CP_HEAD] __attribute__((aligned(16)));
    size_t h = cp_begin(st, &p, key, nonce, aad, aad_n, head, n);
    if (h > n) h = n;
    if (h) { xor_head(out, in, head + 64, h); poly_pad(&p, out, h); }
    for (size_t off = h; off < n;) {
        size_t m = n - off < CP_CHUNK ? n - off : CP_CHUNK;
        chacha_xor(st, in + off, out + off, m);
        poly_pad(&p, out + off, m);
        off += m;
    }
    cp_end(st, &p, aad_n, n, tag);
    cr_wipe(head, sizeof head);
}

int cr_chapoly_open(const unsigned char key[32], const unsigned char nonce[12], const void *aad, size_t aad_n,
                    const unsigned char *in, unsigned char *out, size_t n, const unsigned char tag[16]) {
    uint32_t st[16];
    struct poly p;
    unsigned char head[CP_HEAD] __attribute__((aligned(16))), calc[16];
    size_t h = cp_begin(st, &p, key, nonce, aad, aad_n, head, n);
    if (h > n) h = n;
    if (h) { poly_pad(&p, in, h); xor_head(out, in, head + 64, h); }
    for (size_t off = h; off < n;) {
        size_t m = n - off < CP_CHUNK ? n - off : CP_CHUNK;
        poly_pad(&p, in + off, m);
        chacha_xor(st, in + off, out + off, m);
        off += m;
    }
    cp_end(st, &p, aad_n, n, calc);
    const unsigned bad = cr_verdict(cr_diff(calc, tag, 16));
    cr_wipe(head, sizeof head);
    cr_wipe(calc, sizeof calc);
    if (bad) { if (n) cr_wipe(out, n); return -1; }     /* непроверенный открытый текст наружу не выходит */
    return 0;
}
