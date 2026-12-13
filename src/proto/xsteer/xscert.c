/* XSC2 и XSC3. Проверяем от закреплённого корня к статическому ключу Noise.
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
    if (!n || n > sizeof(t->chain) || revoked(t, t->root)) return -1;
    uint64_t lo = 0, hi = UINT64_MAX;
    uint16_t mask = UINT16_MAX;
    const uint8_t *issuer = t->root;
    const uint8_t *zone = NULL, *b = chain;
    size_t zone_n = 0;
    int previous = 0;
    /* После закрепления нового корня префикс перехода можно пропустить.
     * Следующий сертификат обязан иметь подпись уже закреплённого ключа. */
    if (n >= XS_CERT_SIZE && b[4]==5 && !memcmp(b+32,t->root,32)) {
        size_t step=XS_CERT_SIZE+b[5];
        if (step>=n || memcmp(b,b[5] ? "XSC3" : "XSC2",4)) return -1;
        b+=step;
        n-=step;
    }
    while (n >= XS_CERT_SIZE) {
        size_t len = b[5], size = XS_CERT_SIZE + len;
        const uint8_t *name = b + 64;
        if (size > n || len > 253 || memcmp(b,len ? "XSC3" : "XSC2",4)) return -1;
        uint64_t start = get_time64(b + 8), end = get_time64(b + 16);
        uint16_t rights = (uint16_t)((b[6] << 8) | b[7]);
        if (revoked(t,b+32) || start < lo || end > hi || now < start || now >= end ||
            !rights || (rights & ~mask) || (rights & need) != need ||
            sc_ed25519_verify(issuer,b,64+len,b+64+len)) return -1;
        int role = b[4];
        if (role == 2 || role == 4 || role == 5) {
            size_t dn = len;
            const uint8_t *domain = name;
            if (len && role == 2) {
                if (!xs_node_name(name,len)) return -1;
                domain = (const uint8_t *)memchr(name,'.',len) + 1;
                dn = len - 4 - (size_t)(domain - name);
            } else if (len && (len > 247 || !xs_labels(name,len))) return -1;
            if (zone_n && (dn < zone_n || (dn > zone_n && domain[dn-zone_n-1] != '.') ||
                           memcmp(domain+dn-zone_n,zone,zone_n))) return -1;
            zone = domain;
            zone_n = dn;
        } else if (len) return -1;
        if (size == n) {
            if (memcmp(key,b+32,32) || (hub ? role != 2 : role != 1 && role != 3)) return -1;
            *out = (struct xs_cert){.role=b[4], .rights=rights, .end=end};
            memcpy(out->issuer,issuer,32);
            memcpy(out->name,name,len);
            return 0;
        }
        if (!(role == 5 && !previous) && !(role == 4 && (!previous || previous == 5))) return -1;
        previous = role;
        issuer = b + 32;
        lo = start;
        hi = end;
        mask = rights;
        b += size;
        n -= size;
    }
    return -1;
}
