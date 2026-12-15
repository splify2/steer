/* Один поток QUIC на сессию. Сокет между циклами событий ограничивает
 * очередь, закрытие его клиентской стороны останавливает владельца QUIC. */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "xsquic.h"
#include "xsconf.h"

/* В статической сборке ngtcp2 подключается флагом STEER_XS_QUIC. */
#if defined(STEER_NET1_PLUGIN_xsteer) || defined(QC_WITH_SERVER) || defined(STEER_LIBSTEER) || defined(STEER_XS_QUIC)

struct queued_dg {
    struct queued_dg *next;
    uint64_t at;
    size_t n;
    uint8_t packet[];
};
struct dg_queue {
    struct queued_dg *first,*last;
    unsigned count;
};
struct bridge {
    struct dg_queue out[2];
    unsigned burst;
    int app_dg;
    struct qc *q;
    struct bridge *next;
    int client;
    struct qc_stats snapshot;
    int fd, dg, server, ready, dead;
    uint8_t rx[65536];
    size_t off, n;
};

/* ngtcp2 читает только его владелец. Снаружи доступна копия. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct bridge *head;
int xs_quic_stats(int fd, struct qc_stats *out) {
    pthread_mutex_lock(&lock);
    struct bridge *b=head;
    while (b && b->client!=fd) b=b->next;
    if (b) *out=b->snapshot;
    int rc=b?0:-1;
    pthread_mutex_unlock(&lock);
    return rc;
}

/* Только зашифрованные пакеты. dg служит для пробуждения цикла
 * и приёма DATAGRAM. Для отдельной службы xlossless остаётся обычный
 * двусторонний пакетный сокет. */
static uint64_t now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC,&t);
    return (uint64_t)t.tv_sec*1000000+(uint64_t)t.tv_nsec/1000;
}
int xs_quic_send(int fd,int dg,const uint8_t *p,size_t n,int fast) {
    struct queued_dg *v=malloc(sizeof *v+n);
    if (!v) return -1;
    *v=(struct queued_dg){.at=now_us(),.n=n};
    memcpy(v->packet,p,n);
    pthread_mutex_lock(&lock);
    struct bridge *b=head;
    while (b && (b->client!=fd || b->app_dg!=dg)) b=b->next;
    if (!b || b->out[!!fast].count>=(fast ? 16u : 32u)) {
        pthread_mutex_unlock(&lock);
        free(v);
        return -1;
    }
    int wake=!b->out[0].count && !b->out[1].count;
    struct dg_queue *q=&b->out[!!fast];
    if (q->last) q->last->next=v;
    else q->first=v;
    q->last=v;
    q->count++;
    pthread_mutex_unlock(&lock);
    if (wake) (void)send(dg,"",0,MSG_DONTWAIT|MSG_NOSIGNAL);
    return 0;
}
static int send_queued(struct bridge *b) {
    pthread_mutex_lock(&lock);
    int fast=b->out[1].count && (b->burst<8 || !b->out[0].count);
    struct dg_queue *q=b->out+fast;
    struct queued_dg *v=q->first;
    if (v) {
        b->burst=fast ? b->burst+1 : 0;
        q->first=v->next;
        if (!--q->count) q->last=NULL;
    }
    pthread_mutex_unlock(&lock);
    if (!v) return 0;
    if (now_us()-v->at<=(fast ? 40000u : 100000u))
        (void)qc_datagram_send(b->q,v->packet,v->n);
    free(v);
    return 1;
}

static void ready(void *arg) { ((struct bridge *)arg)->ready = 1; }

static void receive(void *arg, int64_t sid, const uint8_t *p, size_t n, int fin) {
    struct bridge *b = arg;
    if (sid || fin || n > sizeof(b->rx) - b->n) { b->dead = 1; return; }
    if (b->off + b->n + n > sizeof(b->rx)) {
        memmove(b->rx, b->rx + b->off, b->n);
        b->off = 0;
    }
    if (n) memcpy(b->rx + b->off + b->n, p, n);
    b->n += n;
}

/* Переполненная очередь теряет датаграмму, поток продолжает работать. */
static void datagram(void *arg, const uint8_t *p, size_t n) {
    struct bridge *b = arg;
    if (b->dg >= 0 && n > 32 && n <= 1132) send(b->dg, p, n, MSG_NOSIGNAL);
}

static const struct qc_ops ops = { .on_datagram = datagram, .on_handshake = ready, .on_stream_data = receive };

static void *pump(void *arg) {
    struct bridge *b = arg;
    uint8_t tx[16384];
    int opened = b->server;
    pthread_mutex_lock(&lock);
    b->next=head;
    head=b;
    pthread_mutex_unlock(&lock);
    struct timespec prev={0};
    while (!b->dead) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC,&now);
        if (now.tv_sec!=prev.tv_sec) {
            prev=now;
            struct qc_stats st;
            qc_stats_get(b->q,&st);
            pthread_mutex_lock(&lock);
            b->snapshot=st;
            pthread_mutex_unlock(&lock);
        }
        if (b->ready && !opened) {
            int64_t sid;
            if (qc_stream_open(b->q, &sid) || sid != 0) break;
            opened = 1;
        }
        size_t room = opened ? qc_stream_room(b->q, 0) : 0;
        struct pollfd f[3] = {
            [2] = { .fd = b->dg, .events = POLLIN },
            [0] = { .fd = qc_fd(b->q), .events = POLLIN },
            { .fd = b->fd, .events = (short)((room ? POLLIN : 0) | (b->n ? POLLOUT : 0)) }
        };
        int ms = b->dg>=0 && send_queued(b) ? 0 : qc_timeout_ms(b->q);
        int rc = poll(f, 3, ms < 0 || ms > 1000 ? 1000 : ms);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (f[1].revents & (POLLERR|POLLHUP))) break;
        if (f[0].revents && qc_on_readable(b->q)) break;
        if (!qc_timeout_ms(b->q) && qc_on_timer(b->q)) break;
        if (f[2].revents & POLLIN) {
            ssize_t n = recv(b->dg, tx, 1132, 0);
            if (n > 0) (void)qc_datagram_send(b->q, tx, (size_t)n);
        }
        if (b->n) {
            ssize_t n = send(b->fd, b->rx + b->off, b->n, MSG_NOSIGNAL);
            if (n < 0 && errno != EAGAIN && errno != EINTR) break;
            if (n > 0) {
                b->off += (size_t)n;
                b->n -= (size_t)n;
                if (!b->server) {
                    qc_stream_consumed(b->q, 0, (size_t)n);
                    qc_flush_credit(b->q);
                }
            }
        }
        if (f[1].revents & POLLIN) {
            ssize_t n = recv(b->fd, tx, room < sizeof(tx) ? room : sizeof(tx), 0);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n <= 0 || qc_stream_send(b->q, 0, tx, (size_t)n, 0) != n) break;
        }
    }
    pthread_mutex_lock(&lock);
    struct bridge **ptr=&head;
    while (*ptr!=b) ptr=&(*ptr)->next;
    *ptr=b->next;
    pthread_mutex_unlock(&lock);
    for (unsigned i=0;i<2;i++) while (b->out[i].first) {
        struct queued_dg *v=b->out[i].first;
        b->out[i].first=v->next;
        free(v);
    }
    qc_close(b->q, 0);
    qc_free(b->q);
    close(b->fd);
    if (b->dg >= 0) close(b->dg);
    free(b);
    return NULL;
}

static int start(struct bridge *b, int *dg) {
    int fd[2], pair[2], cap = 8192;
    b->dg = -1;
    if (dg) {
        *dg = -1;
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair)) goto fail;
        b->dg = pair[0];
        b->app_dg=*dg=pair[1];
        for (int j = 0; j < 2; j++) setsockopt(pair[j], SOL_SOCKET, SO_SNDBUF, &cap, sizeof(cap));
    }
    if (!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd)) {
        b->fd = fd[0];
        b->client = fd[1];
        pthread_t th;
        if (!pthread_create(&th, NULL, pump, b)) {
            pthread_detach(th);
            return fd[1];
        }
        close(fd[0]);
        close(fd[1]);
    }
    if (dg) { close(*dg); *dg = -1; close(b->dg); }
fail:
    qc_free(b->q);
    free(b);
    return -1;
}

static int connect_quic(const struct qc_cfg *cfg, int *dg, const struct xs_conf *cfx) {
    struct bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    struct qc_cfg c = *cfg;
    c.alpn = "xsteer/2";
    c.datagram_max = dg ? 1200 : 0;
    c.flow_manual = 1;
    c.max_stream_data = c.max_data = sizeof(b->rx);
    c.max_window = c.max_stream_window = sizeof(b->rx);
    c.send_buf = 256 * 1024;
    c.early_data = 0;
    c.bbr = !c.brutal_bps;
    if (qc_open_prepared(&c, &ops, b, &b->q, cfx ? cfx->protect : NULL, cfx ? cfx->protect_arg : NULL)) { free(b); return -1; }
    return start(b, dg);
}

#ifdef QC_WITH_SERVER
int xs_quic_serve(const struct qc_srv_cfg *cfg, uint16_t *port, int *dg) {
    struct bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    b->server = 1;
    struct qc_srv_cfg c = *cfg;
    c.alpn = "xsteer/2";
    c.datagram_max = dg ? 1200 : 0;
    c.max_streams = 1;
    if (qc_listen(&c, &ops, b, &b->q)) { free(b); return -1; }
    *port = qc_local_port(b->q);
    return start(b, dg);
}
#endif
#else
int xs_quic_send(int fd,int dg,const uint8_t *p,size_t n,int fast) {
    (void)fd; (void)dg; (void)p; (void)n; (void)fast; return -1;
}
int xs_quic_stats(int fd, struct qc_stats *out) { (void)fd; (void)out; return -1; }
static int connect_quic(const struct qc_cfg *cfg, int *dg, const struct xs_conf *cfx) { (void)cfx; (void)cfg; (void)dg; return -1; }
#endif


int xs_quic_connect(const struct qc_cfg *cfg, int *dg) {
    return connect_quic(cfg,dg,NULL);
}

static void root_pem(const struct xs_conf *c, char *pem) {
    strcpy(pem,"-----BEGIN CERTIFICATE-----\n");
    size_t n=strlen(pem);
    for (size_t i=0;c->tls_ca[i];i++) {
        if (i && !(i%64)) pem[n++]='\n';
        pem[n++]=c->tls_ca[i];
    }
    strcpy(pem+n,"\n-----END CERTIFICATE-----\n");
}

/* Обе несущие проверяют одно имя. Для XSN4/5 оно задано подписанной
 * политикой, у старого именованного каталога проверяется SAN IP. */
static const char *server_name(const struct xs_conf *c, const char *host) {
    if (strcmp(c->tls_name,"@node")) return c->tls_name;
    return c->nodes_n>=4 && c->nodes[3]>='4' ? c->sni : host;
}

int xs_quic_profile(const struct xs_conf *c, struct qc_cfg *q, int *dg) {
    if (!*c->tls_name) return connect_quic(q,dg,c);
    if (!q->host || !*q->host) return -1;
    char pem[sizeof c->tls_ca + 128];
    struct qc_cfg cfg=*q;
    cfg.sni=server_name(c,q->host);
    cfg.insecure=0;
    cfg.ca_file=c->tls_ca_file;
    if (*c->tls_ca) {
        root_pem(c,pem);
        cfg.ca_pem=(const uint8_t *)pem;
        cfg.ca_pem_n=strlen(pem);
    }
    return connect_quic(&cfg,dg,c);
}

#include "tlsstream.h"
int xs_tcp_profile(const struct xs_conf *c, int fd) {
    return xs_tcp_peer(c,fd,c->peer[0].endpoint);
}
int xs_tcp_peer(const struct xs_conf *c, int fd, const char *host) {
    if (fd < 0 || !*c->tls_name) return fd;
#if defined(STEER_NET1_PLUGIN_xsteer) || defined(STEER_LIBSTEER) || defined(STEER_XS_TCP_ONLY) || defined(QC_WITH_SERVER) || defined(STEER_XS_QUIC)
    char pem[sizeof c->tls_ca + 128];
    if (*c->tls_ca) root_pem(c,pem);
    return qcssl_tcp(fd,server_name(c,host),"xsteer/2",
                     *c->tls_ca ? pem : NULL,c->tls_ca_file);
#else
    (void)host;
    close(fd);
    return -1;
#endif
}
