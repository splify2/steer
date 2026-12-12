/* XSC2. Проверяем от закреплённого корня к статическому ключу Noise.
 * Только последний элемент может удостоверять участника. */
#include <string.h>
#include "xscert.h"
#include "scrypto.h"

static uint64_t get_time64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static int revoked(const struct xs_trust *t, const uint8_t *k) {
    static const uint8_t zero[32];
    if (!memcmp(k, zero, 32)) return 1;
    for (size_t i = 0; i < t->revoked_n; i++)
        if (!memcmp(k, t->revoked[i], 32)) return 1;
    return 0;
}

int xs_cert_verify(const struct xs_trust *t, const uint8_t *chain, size_t n,
                   const uint8_t key[32], int hub, uint16_t need, uint64_t now,
                   struct xs_cert *out) {
    if (!n || n % XS_CERT_SIZE || n > sizeof(t->chain) || revoked(t, t->root)) return -1;
    uint64_t lo = 0, hi = UINT64_MAX;
    uint16_t mask = UINT16_MAX;
    const uint8_t *issuer = t->root;
    for (const uint8_t *b = chain; n; n -= XS_CERT_SIZE, b += XS_CERT_SIZE) {
        uint64_t start = get_time64(b + 8), end = get_time64(b + 16);
        uint16_t rights = (uint16_t)((b[6] << 8) | b[7]);
        if (memcmp(b, "XSC2", 4) || b[5] || revoked(t, b + 32) ||
            start < lo || end > hi || now < start || now >= end ||
            !rights || (rights & ~mask) || (rights & need) != need ||
            sc_ed25519_verify(issuer, b, 64, b + 64) != 0) return -1;
        if (n == XS_CERT_SIZE) {
            if (memcmp(key, b + 32, 32) || (hub ? b[4] != 2 : b[4] != 1 && b[4] != 3))
                return -1;
            *out = (struct xs_cert){ b[4], rights, end };
            return 0;
        }
        if (!(b[4] == 5 && b == chain) && !(b[4] == 4 && n == 2 * XS_CERT_SIZE))
            return -1;
        issuer = b + 32;
        lo = start;
        hi = end;
        mask = rights;
    }
    return -1;
}
