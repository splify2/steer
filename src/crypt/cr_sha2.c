/* SHA-224/256/384/512 (FIPS 180-4), общий потоковый контекст хешей, HMAC (RFC 2104) и HKDF (RFC 5869).
 *
 * SHA-256 — с командами процессора, где они есть (SHA-NI, ARMv8 SHA2): им считается транскрипт TLS и Noise у
 * xsteer. SHA-512 — только переносимый и свёрнутый в цикл: десяток вызовов на рукопожатие. */
#include "cr.h"
#if defined(__x86_64__)
#include <immintrin.h>
#elif defined(__aarch64__)
#include <arm_neon.h>
#endif

static const uint32_t K256[64] __attribute__((aligned(16))) = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full, 0xe9b5dba58189dbbcull,
    0x3956c25bf348b538ull, 0x59f111f1b605d019ull, 0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull,
    0xd807aa98a3030242ull, 0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull, 0xc19bf174cf692694ull,
    0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull, 0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull,
    0x2de92c6f592b0275ull, 0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full, 0xbf597fc7beef0ee4ull,
    0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull, 0x06ca6351e003826full, 0x142929670a0e6e70ull,
    0x27b70a8546d22ffcull, 0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull, 0x92722c851482353bull,
    0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull, 0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull,
    0xd192e819d6ef5218ull, 0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull, 0x34b0bcb5e19b48a8ull,
    0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull, 0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull,
    0x748f82ee5defb2fcull, 0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull, 0xc67178f2e372532bull,
    0xca273eceea26619cull, 0xd186b8c721c0c207ull, 0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull,
    0x06f067aa72176fbaull, 0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull, 0x431d67c49c100d4cull,
    0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull, 0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

/* ---- сжатие ----------------------------------------------------------------------------------- */

#define R256(a, b, c, d, e, f, g, h, k, w) do { \
    uint32_t t1 = h + (cr_ror32(e, 6) ^ cr_ror32(e, 11) ^ cr_ror32(e, 25)) + (g ^ (e & (f ^ g))) + (k) + (w); \
    d += t1; \
    h = t1 + (cr_ror32(a, 2) ^ cr_ror32(a, 13) ^ cr_ror32(a, 22)) + ((a & b) | (c & (a | b))); \
} while (0)

static void sha256_c(uint32_t s[8], const unsigned char *p, size_t blocks) {
    uint32_t w[16];
    while (blocks--) {
        uint32_t a = s[0], b = s[1], c = s[2], d = s[3], e = s[4], f = s[5], g = s[6], h = s[7];
        for (int i = 0; i < 16; i++) w[i] = cr_ld32be(p + 4 * i);
        for (int i = 0;; i += 8) {
            const uint32_t *k = K256 + i;
            uint32_t *x = w + (i & 8);
            R256(a, b, c, d, e, f, g, h, k[0], x[0]);
            R256(h, a, b, c, d, e, f, g, k[1], x[1]);
            R256(g, h, a, b, c, d, e, f, k[2], x[2]);
            R256(f, g, h, a, b, c, d, e, k[3], x[3]);
            R256(e, f, g, h, a, b, c, d, k[4], x[4]);
            R256(d, e, f, g, h, a, b, c, k[5], x[5]);
            R256(c, d, e, f, g, h, a, b, k[6], x[6]);
            R256(b, c, d, e, f, g, h, a, k[7], x[7]);
            if (i == 56) break;
            if (i & 8)
                for (int j = 0; j < 16; j++) {
                    uint32_t u = w[(j + 1) & 15], v = w[(j + 14) & 15];
                    w[j] += (cr_ror32(u, 7) ^ cr_ror32(u, 18) ^ (u >> 3)) + w[(j + 9) & 15] +
                            (cr_ror32(v, 17) ^ cr_ror32(v, 19) ^ (v >> 10));
                }
        }
        s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
        p += 64;
    }
    cr_wipe(w, sizeof w);
}

#if defined(__x86_64__)
__attribute__((target("sha,sse4.1,ssse3")))
static void sha256_hw(uint32_t s[8], const unsigned char *p, size_t blocks) {
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bll, 0x0405060700010203ll);
    __m128i t = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)s), 0xb1);
    __m128i u = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(s + 4)), 0x1b);
    __m128i abef = _mm_alignr_epi8(t, u, 8), cdgh = _mm_blend_epi16(u, t, 0xf0);
    while (blocks--) {
        const __m128i a0 = abef, c0 = cdgh;
        /* Четыре слова расписания — именованные переменные, а не массив с индексом по модулю: массив компилятор
         * держит в памяти и на каждый шаг считает адреса (на aarch64 это втрое больше команд на блок). */
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)p), swap);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16)), swap);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 32)), swap);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 48)), swap);
#define SHA_RND(w, i) { \
            const __m128i x_ = _mm_add_epi32(w, _mm_load_si128((const __m128i *)(K256 + 4 * (i)))); \
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, x_); \
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(x_, 0x0e)); }
#define SHA_MSG(a, b, c, d, i) { \
            a = _mm_sha256msg2_epu32(_mm_add_epi32(_mm_sha256msg1_epu32(a, b), _mm_alignr_epi8(d, c, 4)), d); \
            SHA_RND(a, i) }
        SHA_RND(m0, 0) SHA_RND(m1, 1) SHA_RND(m2, 2) SHA_RND(m3, 3)
        for (int i = 4; i < 16; i += 4) {
            SHA_MSG(m0, m1, m2, m3, i) SHA_MSG(m1, m2, m3, m0, i + 1) SHA_MSG(m2, m3, m0, m1, i + 2) SHA_MSG(m3, m0, m1, m2, i + 3)
        }
#undef SHA_RND
#undef SHA_MSG
        abef = _mm_add_epi32(abef, a0);
        cdgh = _mm_add_epi32(cdgh, c0);
        p += 64;
    }
    t = _mm_shuffle_epi32(abef, 0x1b);
    u = _mm_shuffle_epi32(cdgh, 0xb1);
    _mm_storeu_si128((__m128i *)s, _mm_blend_epi16(t, u, 0xf0));
    _mm_storeu_si128((__m128i *)(s + 4), _mm_alignr_epi8(u, t, 8));
}
#elif defined(__aarch64__)
#if defined(__clang__)
__attribute__((target("sha2")))
#else
__attribute__((target("+sha2")))
#endif
static void sha256_hw(uint32_t s[8], const unsigned char *p, size_t blocks) {
    uint32x4_t a = vld1q_u32(s), e = vld1q_u32(s + 4);
    while (blocks--) {
        const uint32x4_t a0 = a, e0 = e;
        uint32x4_t m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p))), m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 16)));
        uint32x4_t m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 32))), m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p + 48)));
#define SHA_RND(w, i) { \
            const uint32x4_t x_ = vaddq_u32(w, vld1q_u32(K256 + 4 * (i))), n_ = vsha256hq_u32(a, e, x_); \
            e = vsha256h2q_u32(e, a, x_); \
            a = n_; }
#define SHA_MSG(q, b, c, d, i) { q = vsha256su1q_u32(vsha256su0q_u32(q, b), c, d); SHA_RND(q, i) }
        SHA_RND(m0, 0) SHA_RND(m1, 1) SHA_RND(m2, 2) SHA_RND(m3, 3)
        for (int i = 4; i < 16; i += 4) {
            SHA_MSG(m0, m1, m2, m3, i) SHA_MSG(m1, m2, m3, m0, i + 1) SHA_MSG(m2, m3, m0, m1, i + 2) SHA_MSG(m3, m0, m1, m2, i + 3)
        }
#undef SHA_RND
#undef SHA_MSG
        a = vaddq_u32(a, a0);
        e = vaddq_u32(e, e0);
        p += 64;
    }
    vst1q_u32(s, a);
    vst1q_u32(s + 4, e);
}
#endif

static void sha256_blocks(uint32_t s[8], const unsigned char *p, size_t blocks) {
#if defined(__x86_64__) || defined(__aarch64__)
    if (cr_cpu() & CR_CPU_SHA256) { sha256_hw(s, p, blocks); return; }
#endif
    sha256_c(s, p, blocks);
}

static void sha512_blocks(uint64_t s[8], const unsigned char *p, size_t blocks) {
    uint64_t w[16], v[8];
    while (blocks--) {
        memcpy(v, s, 64);
        for (int i = 0; i < 80; i++) {
            uint64_t x;
            if (i < 16) x = w[i] = cr_ld64be(p + 8 * i);
            else {
                uint64_t a = w[(i + 1) & 15], b = w[(i + 14) & 15];
                x = w[i & 15] += (cr_ror64(a, 1) ^ cr_ror64(a, 8) ^ (a >> 7)) + w[(i + 9) & 15] +
                                 (cr_ror64(b, 19) ^ cr_ror64(b, 61) ^ (b >> 6));
            }
            /* Вместо сдвига восьми переменных двигается начало: a лежит в v[-i & 7]. */
#define V(n) v[((n) - i) & 7]
            uint64_t e = V(4), a = V(0);
            uint64_t t = V(7) + (cr_ror64(e, 14) ^ cr_ror64(e, 18) ^ cr_ror64(e, 41)) +
                         (V(6) ^ (e & (V(5) ^ V(6)))) + K512[i] + x;
            V(3) += t;
            V(7) = t + (cr_ror64(a, 28) ^ cr_ror64(a, 34) ^ cr_ror64(a, 39)) + ((a & V(1)) | (V(2) & (a | V(1))));
#undef V
        }
        for (int i = 0; i < 8; i++) s[i] += v[i];
        p += 128;
    }
    cr_wipe(w, sizeof w);
    cr_wipe(v, sizeof v);
}

/* ---- поток ------------------------------------------------------------------------------------ */

size_t cr_hash_len(int alg) {
    switch (alg) {
        case CR_SHA256: return 32;
        case CR_SHA384: return 48;
        case CR_SHA512: return 64;
        case CR_SHA1:   return 20;
        case CR_SHA224: return 28;
        case CR_MD5:    return 16;
    }
    return 0;
}

static unsigned block_len(int alg) { return alg == CR_SHA384 || alg == CR_SHA512 ? 128 : 64; }

int cr_hash_init(struct cr_hash *c, int alg) {
    static const uint32_t i256[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    static const uint32_t i224[8] = { 0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
                                      0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4 };
    static const uint32_t i1[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    static const uint64_t i512[8] = {
        0x6a09e667f3bcc908ull, 0xbb67ae8584caa73bull, 0x3c6ef372fe94f82bull, 0xa54ff53a5f1d36f1ull,
        0x510e527fade682d1ull, 0x9b05688c2b3e6c1full, 0x1f83d9abfb41bd6bull, 0x5be0cd19137e2179ull };
    static const uint64_t i384[8] = {
        0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
        0x67332667ffc00b31ull, 0x8eb44a8768581511ull, 0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull };
    c->alg = 0;
    switch (alg) {
        case CR_SHA256: memcpy(c->h.w, i256, 32); break;
        case CR_SHA224: memcpy(c->h.w, i224, 32); break;
        case CR_SHA1: case CR_MD5: memcpy(c->h.w, i1, 20); break;     /* у MD5 — первые четыре слова */
        case CR_SHA512: memcpy(c->h.q, i512, 64); break;
        case CR_SHA384: memcpy(c->h.q, i384, 64); break;
        default: return -1;
    }
    c->len = 0;
    c->left = 0;
    c->alg = (unsigned char)alg;
    return 0;
}

static void blocks(struct cr_hash *c, const unsigned char *p, size_t n) {
    switch (c->alg) {
        case CR_SHA256: case CR_SHA224: sha256_blocks(c->h.w, p, n); break;
        case CR_SHA1: cr_sha1_blocks(c->h.w, p, n); break;
        case CR_MD5: cr_md5_blocks(c->h.w, p, n); break;
        default: sha512_blocks(c->h.q, p, n);
    }
}

void cr_hash_update(struct cr_hash *c, const void *d, size_t n) {
    const unsigned char *p = d;
    const unsigned bl = block_len(c->alg);
    if (!n) return;
    c->len += n;
    if (c->left) {
        size_t k = bl - c->left;
        if (k > n) k = n;
        memcpy(c->buf + c->left, p, k);
        p += k; n -= k;
        c->left = (unsigned char)(c->left + k);
        if (c->left < bl) return;
        blocks(c, c->buf, 1);
        c->left = 0;
    }
    if (n >= bl) {
        size_t k = n / bl;
        blocks(c, p, k);
        p += k * bl; n -= k * bl;
    }
    if (n) memcpy(c->buf, p, n);
    c->left = (unsigned char)n;
}

void cr_hash_final(struct cr_hash *c, unsigned char *out) {
    const int alg = c->alg;
    const unsigned bl = block_len(alg), tail = bl / 8;
    unsigned n = c->left;
    c->buf[n++] = 0x80;
    if (n > bl - tail) { memset(c->buf + n, 0, bl - n); blocks(c, c->buf, 1); n = 0; }
    memset(c->buf + n, 0, bl - n);
    /* Старшая половина 128-битной длины SHA-512 — нуль: 2^61 байт через нас не пройдёт. */
    if (alg == CR_MD5) cr_st64(c->buf + bl - 8, c->len << 3);
    else cr_st64be(c->buf + bl - 8, c->len << 3);
    blocks(c, c->buf, 1);
    unsigned char o[64];
    if (bl == 128) for (int i = 0; i < 8; i++) cr_st64be(o + 8 * i, c->h.q[i]);
    else if (alg == CR_MD5) for (int i = 0; i < 4; i++) cr_st32(o + 4 * i, c->h.w[i]);
    else for (int i = 0; i < 8; i++) cr_st32be(o + 4 * i, c->h.w[i]);
    memcpy(out, o, cr_hash_len(alg));
    cr_wipe(o, sizeof o);
    cr_wipe(c, sizeof *c);
}

void cr_hash(int alg, const void *d, size_t n, unsigned char *out) {
    struct cr_hash c;
    if (cr_hash_init(&c, alg)) return;
    cr_hash_update(&c, d, n);
    cr_hash_final(&c, out);
}

/* ---- HMAC и HKDF ------------------------------------------------------------------------------ */

void cr_hmac_init(struct cr_hmac *m, int alg, const void *key, size_t key_n) {
    unsigned char k[128];
    const unsigned bl = block_len(alg);
    memset(k, 0, sizeof k);
    if (key_n > bl) cr_hash(alg, key, key_n, k);
    else if (key_n) memcpy(k, key, key_n);
    for (unsigned i = 0; i < bl; i++) k[i] ^= 0x36;
    cr_hash_init(&m->in, alg);
    cr_hash_update(&m->in, k, bl);
    for (unsigned i = 0; i < bl; i++) k[i] ^= 0x36 ^ 0x5c;
    cr_hash_init(&m->out, alg);
    cr_hash_update(&m->out, k, bl);
    cr_wipe(k, sizeof k);
}

void cr_hmac_update(struct cr_hmac *m, const void *d, size_t n) { cr_hash_update(&m->in, d, n); }

void cr_hmac_final(struct cr_hmac *m, unsigned char *out) {
    unsigned char t[CR_HASH_MAX];
    size_t n = cr_hash_len(m->in.alg);
    cr_hash_final(&m->in, t);
    cr_hash_update(&m->out, t, n);
    cr_hash_final(&m->out, out);
    cr_wipe(t, sizeof t);
}

void cr_hmac(int alg, const void *key, size_t key_n, const void *d, size_t n, unsigned char *out) {
    struct cr_hmac m;
    cr_hmac_init(&m, alg, key, key_n);
    cr_hmac_update(&m, d, n);
    cr_hmac_final(&m, out);
}

int cr_hkdf_expand(int alg, const void *prk, size_t prk_n, const void *info, size_t info_n,
                   unsigned char *out, size_t out_n) {
    unsigned char t[CR_HASH_MAX];
    const size_t hn = cr_hash_len(alg);
    if (!hn || out_n > 255 * hn) return -1;
    /* Развёрнутый ключ один на все блоки вывода: каждый блок начинается с его копии. */
    struct cr_hmac base, m;
    cr_hmac_init(&base, alg, prk, prk_n);
    for (unsigned char i = 1; out_n; i++) {
        m = base;
        if (i > 1) cr_hmac_update(&m, t, hn);
        cr_hmac_update(&m, info, info_n);
        cr_hmac_update(&m, &i, 1);
        cr_hmac_final(&m, t);
        size_t k = out_n < hn ? out_n : hn;
        memcpy(out, t, k);
        out += k; out_n -= k;
    }
    cr_wipe(&base, sizeof base);
    cr_wipe(t, sizeof t);
    return 0;
}
