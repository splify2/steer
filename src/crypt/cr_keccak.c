/* Keccak-f[1600], SHA-3 и SHAKE (FIPS 202): основа ML-KEM и ML-DSA, маска длины VMess (SHAKE128). */
#include "cr.h"
#if defined(__x86_64__)
#include <immintrin.h>
#endif

static const uint64_t RC[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
    0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};

/* Раунд пишет состояние в соседний массив: два массива по очереди дают компилятору независимые чтения, и на
 * 64 битах это на треть быстрее перестановки на месте. T — слово состояния: uint64_t или четыре таких (AVX2). */
#define ROW(i, b0, b1, b2, b3, b4) \
    e[i] = KXOR(b0, KANDN(b1, b2)); e[i + 1] = KXOR(b1, KANDN(b2, b3)); e[i + 2] = KXOR(b2, KANDN(b3, b4)); \
    e[i + 3] = KXOR(b3, KANDN(b4, b0)); e[i + 4] = KXOR(b4, KANDN(b0, b1))
#define SUM(x) KXOR(KXOR(a[x], a[x + 5]), KXOR(KXOR(a[x + 10], a[x + 15]), a[x + 20]))
#define KROUND(T, rc) do { \
    const T c0 = SUM(0), c1 = SUM(1), c2 = SUM(2), c3 = SUM(3), c4 = SUM(4); \
    const T d0 = KXOR(c4, KROL(c1, 1)), d1 = KXOR(c0, KROL(c2, 1)), d2 = KXOR(c1, KROL(c3, 1)); \
    const T d3 = KXOR(c2, KROL(c4, 1)), d4 = KXOR(c3, KROL(c0, 1)); \
    T b0 = KXOR(a[0], d0), b1 = KROL(KXOR(a[6], d1), 44), b2 = KROL(KXOR(a[12], d2), 43), b3 = KROL(KXOR(a[18], d3), 21), b4 = KROL(KXOR(a[24], d4), 14); \
    ROW(0, b0, b1, b2, b3, b4); \
    e[0] = KXOR(e[0], rc); \
    b0 = KROL(KXOR(a[3], d3), 28); b1 = KROL(KXOR(a[9], d4), 20); b2 = KROL(KXOR(a[10], d0), 3); b3 = KROL(KXOR(a[16], d1), 45); b4 = KROL(KXOR(a[22], d2), 61); \
    ROW(5, b0, b1, b2, b3, b4); \
    b0 = KROL(KXOR(a[1], d1), 1); b1 = KROL(KXOR(a[7], d2), 6); b2 = KROL(KXOR(a[13], d3), 25); b3 = KROL(KXOR(a[19], d4), 8); b4 = KROL(KXOR(a[20], d0), 18); \
    ROW(10, b0, b1, b2, b3, b4); \
    b0 = KROL(KXOR(a[4], d4), 27); b1 = KROL(KXOR(a[5], d0), 36); b2 = KROL(KXOR(a[11], d1), 10); b3 = KROL(KXOR(a[17], d2), 15); b4 = KROL(KXOR(a[23], d3), 56); \
    ROW(15, b0, b1, b2, b3, b4); \
    b0 = KROL(KXOR(a[2], d2), 62); b1 = KROL(KXOR(a[8], d3), 55); b2 = KROL(KXOR(a[14], d4), 39); b3 = KROL(KXOR(a[15], d0), 41); b4 = KROL(KXOR(a[21], d1), 2); \
    ROW(20, b0, b1, b2, b3, b4); \
} while (0)

#define KXOR(x, y) ((x) ^ (y))
#define KANDN(x, y) (~(x) & (y))
#define KROL(x, n) cr_rol64(x, n)
static void keccak_f(uint64_t s[25]) {
    uint64_t t[25];
    for (int r = 0; r < 24; r++) {
        const uint64_t *a = r & 1 ? t : s;
        uint64_t *e = r & 1 ? s : t;
        KROUND(uint64_t, RC[r]);
    }
}
#undef KXOR
#undef KANDN
#undef KROL

#if defined(__x86_64__)
/* Четыре независимых состояния разом: строка матрицы ML-KEM и пачка её шума (cr_mlkem.c). */
#define KXOR(x, y) _mm256_xor_si256(x, y)
#define KANDN(x, y) _mm256_andnot_si256(x, y)
#define KROL(x, n) _mm256_or_si256(_mm256_slli_epi64(x, n), _mm256_srli_epi64(x, 64 - (n)))
__attribute__((target("avx2"))) void cr_keccak_x4(uint64_t q[100]) {
    __m256i s[25], t[25];
    for (int i = 0; i < 25; i++) s[i] = _mm256_loadu_si256((const __m256i *)(q + 4 * i));
    for (int r = 0; r < 24; r++) {
        const __m256i *a = r & 1 ? t : s;
        __m256i *e = r & 1 ? s : t;
        KROUND(__m256i, _mm256_set1_epi64x((long long)RC[r]));
    }
    for (int i = 0; i < 25; i++) _mm256_storeu_si256((__m256i *)(q + 4 * i), s[i]);
}
#endif

void cr_keccak_init(struct cr_keccak *k, unsigned rate) {
    memset(k->a, 0, sizeof k->a);
    k->rate = rate;
    k->pos = 0;
}

static void xor_at(struct cr_keccak *k, unsigned pos, unsigned char b) {
    k->a[pos >> 3] ^= (uint64_t)b << (8 * (pos & 7));
}

void cr_keccak_absorb(struct cr_keccak *k, const void *d, size_t n) {
    const unsigned char *p = d;
    while (n) {
        if (!(k->pos & 7) && n >= 8) {
            k->a[k->pos >> 3] ^= cr_ld64(p);
            p += 8; n -= 8; k->pos += 8;
        } else {
            xor_at(k, k->pos++, *p++);
            n--;
        }
        if (k->pos == k->rate) { keccak_f(k->a); k->pos = 0; }
    }
}

void cr_keccak_pad(struct cr_keccak *k, unsigned char domain) {
    xor_at(k, k->pos, domain);
    xor_at(k, k->rate - 1, 0x80);
    k->pos = k->rate;                       /* первый squeeze начнёт с перестановки */
}

void cr_keccak_squeeze(struct cr_keccak *k, unsigned char *out, size_t n) {
    while (n) {
        if (k->pos == k->rate) { keccak_f(k->a); k->pos = 0; }
        if (!(k->pos & 7) && n >= 8) {
            cr_st64(out, k->a[k->pos >> 3]);
            out += 8; n -= 8; k->pos += 8;
        } else {
            *out++ = (unsigned char)(k->a[k->pos >> 3] >> (8 * (k->pos & 7)));
            k->pos++; n--;
        }
    }
}

static void sponge(unsigned rate, unsigned char dom, unsigned char *out, size_t out_n,
                   const void *a, size_t an, const void *b, size_t bn) {
    struct cr_keccak k;
    cr_keccak_init(&k, rate);
    cr_keccak_absorb(&k, a, an);
    cr_keccak_absorb(&k, b, bn);
    cr_keccak_pad(&k, dom);
    cr_keccak_squeeze(&k, out, out_n);
    cr_wipe(&k, sizeof k);
}

void cr_shake256(unsigned char *out, size_t out_n, const void *a, size_t an, const void *b, size_t bn) {
    sponge(CR_SHAKE256_RATE, 0x1f, out, out_n, a, an, b, bn);
}
void cr_sha3(unsigned rate, unsigned char *out, size_t out_n, const void *a, size_t an, const void *b, size_t bn) {
    sponge(rate, 0x06, out, out_n, a, an, b, bn);
}
