/* Keccak-f[1600], SHA-3 и SHAKE (FIPS 202): основа ML-KEM и ML-DSA, маска длины VMess (SHAKE128). */
#include "cr.h"

static const uint64_t RC[24] = {
    0x0000000000000001ull, 0x0000000000008082ull, 0x800000000000808aull, 0x8000000080008000ull,
    0x000000000000808bull, 0x0000000080000001ull, 0x8000000080008081ull, 0x8000000000008009ull,
    0x000000000000008aull, 0x0000000000000088ull, 0x0000000080008009ull, 0x000000008000000aull,
    0x000000008000808bull, 0x800000000000008bull, 0x8000000000008089ull, 0x8000000000008003ull,
    0x8000000000008002ull, 0x8000000000000080ull, 0x000000000000800aull, 0x800000008000000aull,
    0x8000000080008081ull, 0x8000000000008080ull, 0x0000000080000001ull, 0x8000000080008008ull,
};

/* Раунд целиком над локальными переменными: на 64 битах всё состояние почти помещается в регистрах. */
static void keccak_f(uint64_t a[25]) {
    for (int r = 0; r < 24; r++) {
        uint64_t c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20], c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21];
        uint64_t c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22], c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23];
        uint64_t c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24];
        const uint64_t d0 = c4 ^ cr_rol64(c1, 1), d1 = c0 ^ cr_rol64(c2, 1), d2 = c1 ^ cr_rol64(c3, 1);
        const uint64_t d3 = c2 ^ cr_rol64(c4, 1), d4 = c3 ^ cr_rol64(c0, 1);
        /* theta и rho по циклу pi: b — значение, которое переезжает в следующую клетку. */
        const uint64_t a1 = cr_rol64(a[1] ^ d1, 1);
        a[0] ^= d0;
#define M(to, from, d, n) a[to] = cr_rol64(a[from] ^ d, n)
        M(1, 6, d1, 44);   M(6, 9, d4, 20);   M(9, 22, d2, 61);  M(22, 14, d4, 39); M(14, 20, d0, 18);
        M(20, 2, d2, 62);  M(2, 12, d2, 43);  M(12, 13, d3, 25); M(13, 19, d4, 8);  M(19, 23, d3, 56);
        M(23, 15, d0, 41); M(15, 4, d4, 27);  M(4, 24, d4, 14);  M(24, 21, d1, 2);  M(21, 8, d3, 55);
        M(8, 16, d1, 45);  M(16, 5, d0, 36);  M(5, 3, d3, 28);   M(3, 18, d3, 21);  M(18, 17, d2, 15);
        M(17, 11, d1, 10); M(11, 7, d2, 6);   M(7, 10, d0, 3);
#undef M
        a[10] = a1;
        for (int y = 0; y < 25; y += 5) {
            c0 = a[y]; c1 = a[y + 1]; c2 = a[y + 2]; c3 = a[y + 3]; c4 = a[y + 4];
            a[y] = c0 ^ (~c1 & c2);
            a[y + 1] = c1 ^ (~c2 & c3);
            a[y + 2] = c2 ^ (~c3 & c4);
            a[y + 3] = c3 ^ (~c4 & c0);
            a[y + 4] = c4 ^ (~c0 & c1);
        }
        a[0] ^= RC[r];
    }
}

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
