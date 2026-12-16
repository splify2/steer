#ifndef STEER_XSCERT_H
#define STEER_XSCERT_H
#include <stdint.h>
#include <stddef.h>

#define XS_CERT_SIZE 128
#define XS_CHAIN_MAX (3 * (128 + 253))
#define XS_TUN 1
#define XS_LINK 2
#define XS_DOWN 4
#define XS_DNS 8
#define XS_LOSSLESS 16

struct xs_trust {
    uint8_t root[32], chain[XS_CHAIN_MAX], revoked[64][32];
    size_t chain_n, revoked_n;
    int enabled;
    char expected[254];
    uint64_t names_until;
};

struct xs_cert {
    uint8_t role;
    uint16_t rights;
    uint64_t end;
    char name[254];
    size_t count;
};

/* Чтение последней записи для диагностики и флагов до рукопожатия. */
static inline const uint8_t *xs_leaf(const struct xs_trust *t) {
    size_t n=t->chain_n;
    const uint8_t *b=t->chain;
    if (n>sizeof(t->chain)) return NULL;
    for (int i=0; i<3 && n>=XS_CERT_SIZE; i++) {
        size_t step=XS_CERT_SIZE+(size_t)b[5];
        if (n==step) return b;
        if (n<step) return NULL;
        n-=step;
        b+=step;
    }
    return NULL;
}

int xs_valid_name(const char *name,int hub);
int xs_cert_verify(const struct xs_trust *t, const uint8_t *chain, size_t n,
                   const uint8_t key[32], int hub, uint16_t need, uint64_t now,
                   struct xs_cert *out);
#endif
