#ifndef STEER_XSCERT_H
#define STEER_XSCERT_H
#include <stdint.h>
#include <stddef.h>

#define XS_CERT_SIZE 128
#define XS_TUN 1
#define XS_LINK 2
#define XS_DOWN 4
#define XS_DNS 8
#define XS_LOSSLESS 16

struct xs_trust {
    uint8_t root[32], chain[3 * XS_CERT_SIZE], revoked[64][32];
    size_t chain_n, revoked_n;
    int enabled;
};

struct xs_cert {
    uint8_t role;
    uint16_t rights;
    uint64_t end;
};

int xs_cert_verify(const struct xs_trust *t, const uint8_t *chain, size_t n,
                   const uint8_t key[32], int hub, uint16_t need, uint64_t now,
                   struct xs_cert *out);
#endif
