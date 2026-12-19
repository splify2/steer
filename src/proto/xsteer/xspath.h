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
    char sni[16][128], first_sni[128], zone[248];
    unsigned legacy_sni;
    uint64_t start, end, serial;
    uint8_t main_key[32];
    struct xp_node node[XP_NODES];
    unsigned count;
};
struct xp_cap { uint32_t cpu, uplink, limit, busy; };
/* Маршруты и метки времени не входят в базовый отчёт 7/8. */
enum xp_reason { XP_NONE, XP_LOSS, XP_DELAY, XP_UNAVAILABLE, XP_REMOVED, XP_MANUAL };
enum { XP_SWITCH_SIZE=64, XP_CLASSES_SIZE=44, XP_HISTORY=32, XP_RETRY_MS=120000 };
struct xp_quality { uint32_t rate, rtt, loss; };
struct xp_route {
    uint32_t entry, exit; /* IPv4 в порядке хоста */
    uint16_t port, exit_port;
    uint8_t transport;
    struct xp_quality q;
};
struct xp_switch {
    uint64_t unix_ms;
    uint8_t conn, reason;
    struct xp_route from, to;
};
struct xp_history {
    struct xp_switch events[XP_HISTORY];
    unsigned count, next;
};
const char *xp_reason(unsigned reason);
int xp_same_route(const struct xp_route *a, const struct xp_route *b);
void xp_remember(struct xp_history *, const struct xp_switch *);
void xp_history_json(FILE *, const struct xp_history *, unsigned limit);
void xp_switch_json(FILE *, const struct xp_switch *);
void xp_route_json(FILE *, const struct xp_route *);

struct xp_report {
    uint64_t received;
    struct xp_cap cap;
    uint32_t rate, rtt, loss, bottleneck, kind, confidence, shelf;
    uint32_t action, result, ip, port, transport;
    struct xp_switch last;
};
struct xp_series { uint64_t start; unsigned count; };
struct xp_detector {
    struct xp_quality window[6];
    uint32_t rtt[150];
    uint64_t at;
    struct xp_series delay, loss;
    unsigned pos, streak, misses, kind, confidence, shelf;
    enum xp_reason reason;
};
struct xp_clock {
    uint64_t sent[8];
    uint32_t seq, reply;
};
uint32_t xp_stamp(struct xp_clock *, uint64_t us);
int xp_rtt(struct xp_clock *, uint32_t id, uint64_t us, uint32_t *rtt);
struct xp_stats { uint64_t sent, lost; uint32_t rtt, estimate; };
struct xp_meter {
    struct xp_detector detector;
    struct xp_stats prev;
    uint64_t at, ack, received;
    uint32_t peak, age, outgoing, started;
    struct xp_cap local;
};

uint64_t xp_us(void);
uint32_t xp_cpu(enum tls13_aead cipher);
uint32_t xp_available(struct xp_cap c);
void xp_encode(uint8_t *b, const struct xp_report *r);
int xp_decode(struct xp_report *r, const uint8_t *b, size_t n);
size_t xp_report_body(uint8_t *b, const struct xp_report *, const struct xs_channel *,
                      const uint8_t *classes, uint64_t serial);
int xp_read_report(struct xp_report *,const uint8_t *,size_t,const struct xs_channel *,unsigned conn);
static inline int xp_decode_report(struct xp_report *r,const uint8_t *b,size_t n) {
    return n==XP_SIZE || n==XP_SIZE+8 ? xp_decode(r,b,XP_SIZE) : -1;
}
void xp_classify(struct xp_detector *d, struct xp_report *r, struct xp_cap remote, uint64_t now);
uint32_t xp_loss(struct xp_stats prev, struct xp_stats next);
void xp_measure(struct xp_meter *m, struct xp_report *r, uint64_t now, uint64_t ack,
                uint64_t received, struct xp_stats stats);
struct xp_capacity {
    struct { uint32_t out, rate; uint64_t at; } path[XS_PEERS_MAX * XS_CONNS_MAX];
    uint32_t peak;
    uint64_t at;
};
void xp_capacity(struct xp_capacity *state, struct xp_cap *c, unsigned slot, uint32_t out, uint32_t rate, uint64_t now);
struct xp_assembly {
    uint8_t data[XP_MAX];
    size_t used, total;
};
const uint8_t *xp_fragment(struct xp_assembly *a, const uint8_t *p, size_t *len);
int xp_select_node(struct xs_conf *c, const char *choice, int measured);
static inline int xs_select_node(struct xs_conf *c, const char *choice) {
    return xp_select_node(c,choice,1);
}
int xs_bind_node(struct xs_conf *c);
int xp_successor(const struct xp_list *old,const struct xp_list *next);
void xp_note_probe(const struct xs_conf *,unsigned transport,uint32_t rtt);
int xp_choose(struct xs_conf *,const struct xp_list *,const char *choice,int measured);
/* Занята ли нода соседним выходом того же устройства (NULL — соседей не смотреть). */
extern int (*xp_busy)(const uint8_t key[32]);
/* Есть ли в каталоге другая подходящая незанятая нода. */
int xp_has_free(const struct xs_conf *);
int xp_bind(struct xs_conf *,const struct xp_node *);
int xp_country(const char *code);
int xp_verify(struct xp_list *out, const uint8_t *b, size_t n, const struct xs_trust *t, uint64_t now);
int xp_update(struct xp_list *out, const uint8_t *b, size_t n, const struct xs_trust *t, uint64_t now);
size_t xp_load(struct xp_list *out, uint8_t *b, const struct xs_conf *c);
typedef int (*xp_try)(void *,unsigned,struct xp_quality *);
int xp_pick(unsigned count,xp_try probe,void *arg,struct xp_quality current,
            uint32_t demand,struct xp_quality *best);
uint64_t xp_cost(struct xp_quality q, uint32_t demand);
int xp_better(struct xp_quality q, struct xp_quality base, uint32_t demand);
struct xp_quality xp_worst(struct xp_quality a, struct xp_quality b);
int xp_due(const struct xp_detector *, uint64_t now, uint64_t chosen, uint64_t retry, int pinned);
uint64_t xp_retry(uint64_t now, uint32_t probe_ms);
uint64_t xp_series_start(const struct xp_detector *);
void xp_describe(char *buf, size_t n, const struct xp_report *r, struct xp_cap remote);
#endif
