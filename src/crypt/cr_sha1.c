/* SHA-1 и MD5 — для чужих протоколов, которые зашили их в провод (shadowsocks, VMess: src/lib/scrypto.h). Ни
 * TLS, ни проверка сертификатов ими не пользуются. Размер важнее скорости: вход — десятки байт. */
#include "cr.h"

void cr_sha1_blocks(uint32_t h[5], const unsigned char *p, size_t blocks) {
    uint32_t w[16];
    while (blocks--) {
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t x, f;
            if (i < 16) x = w[i] = cr_ld32be(p + 4 * i);
            else x = w[i & 15] = cr_rol32(w[(i + 13) & 15] ^ w[(i + 8) & 15] ^ w[(i + 2) & 15] ^ w[i & 15], 1);
            if (i < 20)      f = (d ^ (b & (c ^ d))) + 0x5a827999;
            else if (i < 40) f = (b ^ c ^ d) + 0x6ed9eba1;
            else if (i < 60) f = ((b & c) | (d & (b | c))) + 0x8f1bbcdc;
            else             f = (b ^ c ^ d) + 0xca62c1d6;
            x += cr_rol32(a, 5) + f + e;
            e = d; d = c; c = cr_rol32(b, 30); b = a; a = x;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
        p += 64;
    }
    cr_wipe(w, sizeof w);
}

/* T[i] = floor(2^32 * |sin(i + 1)|), RFC 1321, 3.4. */
static const uint32_t T5[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};

void cr_md5_blocks(uint32_t h[4], const unsigned char *p, size_t blocks) {
    static const uint8_t rot[4][4] = { { 7, 12, 17, 22 }, { 5, 9, 14, 20 }, { 4, 11, 16, 23 }, { 6, 10, 15, 21 } };
    while (blocks--) {
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        for (unsigned i = 0; i < 64; i++) {
            uint32_t f;
            unsigned g;
            switch (i >> 4) {
                case 0:  f = d ^ (b & (c ^ d)); g = i; break;
                case 1:  f = c ^ (d & (b ^ c)); g = 5 * i + 1; break;
                case 2:  f = b ^ c ^ d;         g = 3 * i + 5; break;
                default: f = c ^ (b | ~d);      g = 7 * i;
            }
            f += a + T5[i] + cr_ld32(p + 4 * (g & 15));
            a = d; d = c; c = b;
            b += cr_rol32(f, rot[i >> 4][i & 3]);
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        p += 64;
    }
}
