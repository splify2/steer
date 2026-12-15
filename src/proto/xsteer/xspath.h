#ifndef STEER_XSPATH_H
#define STEER_XSPATH_H
#include "xschannel.h"
#include <netinet/in.h>

enum { XP_UNKNOWN, XP_SHELF, XP_CONGESTION, XP_ENDPOINT };
enum { XP_REPORT = 7, XP_REPLY, XP_PROBE, XP_BURST, XP_DONE, XP_RELAY, XP_READY };
enum { XP_SIZE = 72, XP_NODES = XS_NODES_MAX, XP_MAX = XS_DIRECTORY_MAX, XP_UPDATE_MAX = XP_MAX + 6 + XP_NODES * 8 };

struct xp_node {
    char name[254], display[193], country[3];
    uint8_t ip4[4], ip6[16], tunnel[4];
    uint8_t key[32], modes, load;
    struct in_addr addr;
    uint16_t port;
    uint32_t rate, rtt;
};
struct xp_list {
    unsigned sni_n, plen;
    uint32_t pool;
    uint8_t ca_hash[32];
    char sni[16][128], first_sni[128];
    unsigned legacy_sni;
    uint64_t start, end, serial;
    uint8_t main_key[32];
    struct xp_node node[XP_NODES];
    unsigned count;
};
struct xp_cap { uint32_t cpu, uplink, limit, busy; };
struct xp_report {
    uint64_t received;
    struct xp_cap cap;
    uint32_t rate, rtt, loss, bottleneck, kind, confidence, shelf;
    uint32_t action, result, ip, port, transport;
};
struct xp_sample { uint32_t rate, rtt, loss; };
struct xp_detector {
    struct xp_sample window[6];
    unsigned pos, base, streak, flat_windows, misses, kind, confidence, shelf, candidate;
};
struct xp_stats { uint64_t sent, lost; uint32_t rtt, estimate; };
struct xp_meter {
    struct xp_detector detector;
    struct xp_stats prev;
    uint64_t at, ack, received;
    uint32_t peak, age, outgoing;
    struct xp_cap local;
};
struct xp_quality { uint32_t rate, rtt; };
uint64_t xp_us(void);
uint32_t xp_cpu(enum tls13_aead cipher);
uint32_t xp_available(struct xp_cap c);
void xp_encode(uint8_t *b, const struct xp_report *r);
int xp_decode(struct xp_report *r, const uint8_t *b, size_t n);
/* Только отчёт 7 может содержать подтверждение XSN5 без Receive и классов.
 * Статический хаб C не использует serial при выдаче каталога. */
static inline int xp_decode_report(struct xp_report *r,const uint8_t *b,size_t n) {
    return n==XP_SIZE || n==XP_SIZE+8 ? xp_decode(r,b,XP_SIZE) : -1;
}
void xp_classify(struct xp_detector *d, struct xp_report *r, struct xp_cap remote);
void xp_measure(struct xp_meter *m, struct xp_report *r, uint64_t now, uint64_t ack,
                uint64_t received, struct xp_stats stats);
struct xp_capacity {
    struct { uint32_t rate; uint64_t at; } path[XS_PEERS_MAX * XS_CONNS_MAX];
    uint32_t peak;
    uint64_t at;
};
void xp_capacity(struct xp_capacity *state, struct xp_cap *c, unsigned slot, uint32_t rate, uint64_t now);
struct xp_assembly {
    uint8_t data[XP_MAX];
    size_t used, total;
};
const uint8_t *xp_fragment(struct xp_assembly *a, const uint8_t *p, size_t *len);
int xs_select_node(struct xs_conf *c, const char *choice);
int xs_bind_node(struct xs_conf *c);
int xp_country(const char *code);
int xp_verify(struct xp_list *out, const uint8_t *b, size_t n, const struct xs_trust *t, uint64_t now);
int xp_update(struct xp_list *out, const uint8_t *b, size_t n, const struct xs_trust *t, uint64_t now);
size_t xp_load(struct xp_list *out, uint8_t *b, const struct xs_conf *c);
int xp_better(struct xp_quality q, struct xp_quality base, int home, uint32_t shelf);
void xp_describe(char *buf, size_t n, const struct xp_report *r, struct xp_cap remote);
#endif
