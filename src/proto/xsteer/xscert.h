#ifndef STEER_XSCERT_H
#define STEER_XSCERT_H
#include <stdint.h>
#include <pthread.h>
#include <stddef.h>
#include <string.h>

#define XS_CERT_SIZE 128
#define XS_CHAIN_MAX (3 * (128 + 253))
#define XS_NODES_MAX 256
#define XS_DIRECTORY_MAX (40 + 332 + 38 + 16 * 128 + XS_NODES_MAX * (136 + 195))
#define XS_TUN 1
#define XS_LINK 2
#define XS_DOWN 4
#define XS_DNS 8
#define XS_LOSSLESS 16

/* Один список на выход. Снимки профиля и задания проб ссылаются
 * на него, копировать до 65536 записей на каждый поток не нужно. */
struct xs_deny {
    pthread_mutex_t lock;
    uint8_t *entries;
    size_t count;
};

struct xs_trust {
    struct xs_deny *network;
    uint64_t generation;
    uint64_t previous_until;
    uint8_t previous[32];
    uint8_t root[32], chain[XS_CHAIN_MAX], revoked[64][32];
    size_t chain_n, revoked_n;
    int enabled;
    char expected[254];
};

struct xs_cert {
    uint8_t issuer[32];
    uint8_t role;
    uint16_t rights;
    uint64_t end;
    char name[254];
};

/* Синтаксис доступен и в сборке чтения конфигурации без криптобиблиотеки. */
static inline int xs_labels(const uint8_t *s, size_t n) {
    if (!n || n > 253) return 0;
    size_t len = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned c = s[i];
        if (c == '.') {
            if (!len || s[i-1] == '-') return 0;
            len = 0;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && len))) return 0;
            if (++len > 63) return 0;
        }
    }
    return len && s[n-1] != '-';
}

static inline int xs_node_name(const uint8_t *s, size_t n) {
    return n >= 7 && xs_labels(s,n) && !memcmp(s+n-4,".xst",4) && memchr(s,'.',n-4);
}

static inline const uint8_t *xs_leaf(const struct xs_trust *t, unsigned *depth) {
    size_t n = t->chain_n;
    unsigned count = 0;
    const uint8_t *b = t->chain;
    while (n >= XS_CERT_SIZE && ++count <= 3) {
        size_t size = XS_CERT_SIZE + b[5];
        if (size > n || memcmp(b,b[5] ? "XSC3" : "XSC2",4)) return NULL;
        if (size == n) {
            if (depth) *depth = count;
            return b;
        }
        n -= size;
        b += size;
    }
    return NULL;
}

int xs_revoked(const struct xs_trust *, const uint8_t key[32], uint64_t now);
int xs_publish_crl(struct xs_trust *, const uint8_t *entries, size_t count);
int xs_cert_verify(const struct xs_trust *t, const uint8_t *chain, size_t n,
                   const uint8_t key[32], int hub, uint16_t need, uint64_t now,
                   struct xs_cert *out);
#endif
