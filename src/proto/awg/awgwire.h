#ifndef STEER_AWGWIRE_H
#define STEER_AWGWIRE_H
#include "awg.h"
#include "awgfd.h"
#include "scrypto.h"
#include "wipe.h"

/* Граница протокола с ОС. Время в мс с загрузки, часы стены нужны
 * только для TAI64N. Внутренние функции вызываются из одного потока. */
#include "awgparams.h"
#define AW_WINDOW 8192
#define AW_LIMIT (UINT64_MAX - AW_WINDOW)
struct aw_noise {
    uint8_t hash[32], chain[32], eph[32];
    uint32_t index;
};
struct aw_keys {
    uint32_t local, remote;
    uint64_t counter, top, seen[AW_WINDOW/64];
    int64_t refresh_tx, refresh_rx, expire;
    int initiator;
    uint8_t tx[32], rx[32];
};
struct aw_packet {
    struct aw_packet *next;
    size_t n;
    uint8_t ip[];
};
struct aw_peer {
    struct aw_noise hs;
    struct aw_keys current, prev, next;
    uint8_t stamp[12], mac1[16], cookie[16];
    uint32_t mac_index, window;
    int64_t cookie_until, last_init, retry, persistent, silence, ack, earliest;
    unsigned attempts, max_attempts, queued;
    int offline, ack_again;
    struct aw_packet *head, *tail;
};
struct aw_ctx {
    struct awg_conf *conf;
    const struct awg_secrets *sec;
    struct aw_peer peer[AWG_MAX_PEERS];
    uint8_t pub[32], secret[32], buf[AW_UDP];
    int64_t now, secret_until, load_until;
    unsigned count;
    int hpk, up, failed;
    void *arg;
    void (*send)(void *, const struct sockaddr_storage *, socklen_t, const uint8_t *, size_t);
    void (*deliver)(void *, const uint8_t *, size_t);
    void (*state)(void *, int);
};
static inline uint32_t aw_get(const uint8_t *p) {
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
static inline void aw_put(uint8_t *p, uint32_t x) {
    for (int i = 0; i < 4; i++) p[i] = x >> (8*i);
}
static inline int aw_equal(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
    return d == 0;
}
uint32_t aw_pick(uint32_t lo, uint32_t hi);
int aw_unpack(struct aw_ctx *, uint8_t **, size_t *);
int aw_send(struct aw_ctx *, int peer, int type, size_t n, const struct sockaddr_storage *, socklen_t);
void aw_blake(uint8_t *, size_t, const uint8_t *, size_t, const void *, size_t);
void aw_label(uint8_t *, const char *, const uint8_t *);
int aw_crypt(int seal, const uint8_t *, const uint8_t *, uint64_t, uint8_t *, size_t);
int aw_init_msg(struct aw_ctx *, int, uint32_t, uint8_t *);
int aw_reply_msg(struct aw_ctx *, const uint8_t *, uint32_t, uint8_t *, struct aw_keys *);
int aw_finish(struct aw_ctx *, int, const uint8_t *, struct aw_keys *);
int aw_start(struct aw_ctx *, struct awg_conf *, const struct awg_secrets *);
void aw_close(struct aw_ctx *);
void aw_out(struct aw_ctx *, const uint8_t *, size_t);
void aw_in(struct aw_ctx *, uint8_t *, size_t, const struct sockaddr_storage *, socklen_t);
int aw_tick(struct aw_ctx *);
void aw_rebind(struct aw_ctx *);
int aw_loop(const struct awg_fd_options *, struct awg_conf *, const struct awg_secrets *);
#endif
