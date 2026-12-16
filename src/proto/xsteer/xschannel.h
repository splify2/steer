#ifndef STEER_XSCHANNEL_H
#define STEER_XSCHANNEL_H
#include "xsprovider.h"
#include "xsepoch.h"
#include <pthread.h>

/* В musl стек нового потока бывает меньше одного разобранного XSN5.
 * В момент замены одновременно живут старая и новая копии профиля. */
static inline int xs_thread(pthread_t *th, void *(*run)(void *), void *arg) {
    pthread_attr_t a;
    int rc=pthread_attr_init(&a);
    if (rc) return rc;
    rc=pthread_attr_setstacksize(&a, 1024*1024);
    if (!rc) rc=pthread_create(th,&a,run,arg);
    pthread_attr_destroy(&a);
    return rc;
}

struct xs_session {
    struct xs_stream stream;
    struct tls13_keys tx, rx;
    struct xs_epoch et, er;
    struct xs_channel channel;
    int peer, conn_id, mtu;
    uint8_t key[32], service, datagram, xloss;
    uint8_t quic; /* service_open владеет локальным концом потока QUIC */
    uint64_t stamp;
};
int xs_session_open(int conn_id, struct xs_session *s, int fd, const struct xs_conf *c,
                    const struct xs_secrets *sec, int server, uint16_t mask, uint8_t mode);
int xs_session_start(struct xs_session *s, int fd, const struct xs_conf *c,
                     const struct xs_secrets *sec, int server, uint16_t mask, uint8_t mode);
void xs_session_stop(struct xs_session *s);
int xs_session_send(struct xs_session *s, uint8_t op, uint32_t id, const void *p, size_t n);
int xs_session_recv(struct xs_session *s, uint8_t *op, uint32_t *id, uint8_t **p, size_t *n);
enum { XS_DG_WINDOW=8192, XS_DG_WORDS=XS_DG_WINDOW/64+1 };
enum xs_dg_error {
    XS_DG_INVALID=-1, XS_DG_EXPIRED=-2, XS_DG_LATE=-3, XS_DG_DUPLICATE=-4, XS_DG_AUTH=-5
};
struct xs_xloss {
    uint64_t probe, echo, last, delivered;
    long long due, since, initial_until;
    uint16_t estimate, measured;
    int blocked, seeded, started;
};
struct xs_datagrams {
    struct xs_xloss path;
    struct tls13_keys tx, rx;
    uint64_t seq, top, until, seen[XS_DG_WORDS];
    uint8_t service, wide;
};
int xs_tun_datagrams(struct xs_datagrams *d, const uint8_t tx[32], const uint8_t rx[32],
                     enum tls13_aead cipher, uint64_t until);
int xs_datagrams_start(struct xs_datagrams *d, const struct xs_session *s);
void xs_datagrams_stop(struct xs_datagrams *d);
void xs_probe_make(struct xs_datagrams *,uint8_t *probe,long long now);
int xs_probe_control(struct xs_datagrams *,const uint8_t *,size_t,long long now,uint8_t *reply);
int xs_datagram_seal(struct xs_datagrams *d, uint8_t *packet, size_t n);
int xs_datagram_open(struct xs_datagrams *d, uint8_t *packet, size_t n);
#endif
