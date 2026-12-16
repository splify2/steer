/* Синхронное установление потока с ограниченным временем ожидания.
 * После подтверждения обе стороны работают с неблокирующим дескриптором. */
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include "xschannel.h"
#include "xsrate.h"
#include "xswire.h"
#include "wipe.h"
#include "scrypto.h"

static int take(struct xs_stream *st, const uint8_t **r, size_t *n) {
    if (xs_stream_wait(st, 5, r)) return -1;
    *n = 5 + ((size_t)(*r)[3] << 8) + (*r)[4];
    if (xs_stream_wait(st, *n, r)) return -1;
    xs_stream_drop(st, *n);
    return 0;
}

static int handshake(struct xs_session *s, struct xs_hs *hs, const struct xs_conf *c,
                     const struct xs_secrets *sec, int server) {
    struct xs_stream *st = &s->stream;
    const uint8_t *r;
    uint8_t buf[4096];
    size_t n, used = 0;
    s->mtu = xs_mtu_clamp(c->mtu);
    s->peer = -1;
    if (server) {
        if (take(st, &r, &n) || xs_hs_server_read(hs, sec, r, n, s->key)) return -1;
        for (size_t j = 0; j < c->peer_n; j++)
            if (!memcmp(c->peer[j].pub, s->key, 32)) s->peer = (int)j;
        if (s->peer < 0) s->channel.mask &= (uint16_t)~(XS_TUN | XS_DNS | XS_LOSSLESS);
        if ((s->channel.mask & (XS_TUN|XS_LINK))==(XS_TUN|XS_LINK) && xs_path_allowed(&c->trust)) hs->path_flag = XS_FLAG_PATH;
        if (!s->channel.mask ||
            xs_hs_server_write(hs, s->mtu, buf, sizeof(buf), &n, &s->tx, &s->rx) ||
            xs_stream_write_raw(st, buf, n) || take(st, &r, &n) ||
            xs_hs_server_confirm(hs, &s->rx, r, n, &used) || used != n) return -1;
    } else {
        memcpy(s->key, c->peer[0].pub, 32);
        if (xs_hs_client_hello(hs, sec, s->key, c->sni, s->mtu, s->conn_id, buf, sizeof(buf), &n) ||
            xs_stream_write_raw(st, buf, n)) return -1;
        size_t got = 0;
        for (int j = 0; !xs_hs_response_complete(buf, got); j++) {
            if (j >= 5 || take(st, &r, &n) || n > sizeof(buf) - got) return -1;
            memcpy(buf + got, r, n);
            got += n;
        }
        if (xs_hs_client_finish(hs, buf, got, &s->tx, &s->rx, &used) || used != got) return -1;
    }
    if (!server && s->channel.mask==XS_TUN) {
        int agreed=s->conn_id & hs->peer.flags;
        s->channel.classes=!!(agreed & XS_FLAG_CLASSES);
        s->datagram=!!(agreed & XS_FLAG_DATAGRAM);
        s->xloss=hs->xloss;
        s->conn_id &= 7;
    }
    if (xs_upgrade(st, hs, &c->trust, &s->channel, &s->tx, &s->rx)) return -1;
    for (s->service = 1; (1u << (s->service - 1)) != s->channel.mask; s->service++) {}
    if (server) s->conn_id = hs->peer.flags & 7;
    s->stamp = hs->peer.stamp;
    if (hs->peer.mtu > 0 && hs->peer.mtu < s->mtu) s->mtu = hs->peer.mtu;
    uint8_t tx[32], rx[32];
    xs_hs_roots(hs, tx, rx);
    xs_epoch_start(&s->et, tx);
    xs_epoch_start(&s->er, rx);
    steer_wipe(tx, 32);
    steer_wipe(rx, 32);
    return 0;
}

void xs_session_stop(struct xs_session *s) {
    xs_epoch_stop(&s->et);
    xs_epoch_stop(&s->er);
    tls13_keys_free(&s->tx);
    tls13_keys_free(&s->rx);
    steer_wipe(s, sizeof(*s));
}

int xs_session_open(int conn_id, struct xs_session *s, int fd, const struct xs_conf *c,
                     const struct xs_secrets *sec, int server, uint16_t mask, uint8_t mode) {
    memset(s, 0, sizeof(*s));
    if (!c->trust.enabled || !sec->provider || fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK))
        return -1;
    xs_stream_init(&s->stream, fd);
    s->conn_id = conn_id;
    s->channel.mask = mask;
    s->channel.mode = mode;
    if (!server && (mask == XS_TUN || mask == XS_DOWN || mode == XS_TEST_PATH)) {
        s->channel.receive = mask == XS_TUN || mask == XS_DOWN;
        s->channel.receive_kbps = mask==XS_TUN ? xs_tun_rate(c,time(NULL)) : xs_rate(c,time(NULL));
    }
    struct xs_hs hs = {0};
    int rc = handshake(s, &hs, c, sec, server);
    xs_hs_wipe(&hs);
    if (rc) xs_session_stop(s);
    return rc;
}

int xs_session_start(struct xs_session *s, int fd, const struct xs_conf *c,
                     const struct xs_secrets *sec, int server, uint16_t mask, uint8_t mode) {
    return xs_session_open(0, s, fd, c, sec, server, mask, mode);
}

static uint8_t service_for(const struct xs_session *s, uint8_t op) {
    return s->channel.mode == XS_PATH && (op == 7 || op == 8) ? 2 : s->service;
}

int xs_session_send(struct xs_session *s, uint8_t op, uint32_t id, const void *p, size_t n) {
    uint8_t r[XS_REC_HDR + XS_MAX_RECORD], *b = r + XS_REC_HDR;
    if ((uint64_t)time(NULL) >= s->channel.until || n > XS_MAX_PLAIN - XS_CHANNEL_HDR ||
        s->stream.dead || xs_stream_busy(&s->stream)) return -1;
    xs_frame_put(b, service_for(s, op), op, id);
    if (n) memcpy(b + XS_CHANNEL_HDR, p, n);
    n += XS_CHANNEL_HDR;
    if (xs_rec_build(r, n + XS_TAG) ||
        xs_epoch_seal(&s->et, &s->tx, s->stream.tx_off, r, XS_REC_HDR, b, n, b + n)) {
        s->stream.dead=1;
        return -1;
    }
    return xs_stream_send(&s->stream, r, XS_REC_HDR + n + XS_TAG);
}

int xs_session_recv(struct xs_session *s, uint8_t *op, uint32_t *id, uint8_t **p, size_t *n) {
    const uint8_t *hdr, *body;
    uint64_t off;
    int rc = xs_stream_recv(&s->stream, &hdr, &body, n, &off);
    if (rc <= 0) return rc;
    uint8_t *b = (uint8_t *)(uintptr_t)body;
    if (*n < XS_TAG + XS_CHANNEL_HDR || (uint64_t)time(NULL) >= s->channel.until ||
        xs_epoch_open(&s->er, &s->rx, off, hdr, XS_REC_HDR, b, *n)) return -1;
    *op = b[2];
    *id = ((uint32_t)b[4]<<24) | ((uint32_t)b[5]<<16) | ((uint32_t)b[6]<<8) | b[7];
    if (!*op || xs_frame_read(b, *n - XS_TAG, service_for(s, *op), *op, *id)) return -1;
    *p = b + XS_CHANNEL_HDR;
    *n -= XS_TAG + XS_CHANNEL_HDR;
    return 1;
}

/* Счётчик xlossless не пересекается со смещениями потока. */
static int dg_key(struct tls13_keys *k, const uint8_t root[32], enum tls13_aead aead, const char *label) {
    uint8_t buf[44];
    int rc = sc_hkdf_expand(SC_SHA256, root, 32, label, strlen(label), buf, sizeof(buf));
    if (!rc) {
        k->aead = aead;
        k->key_n = aead == TLS13_AEAD_AES128 ? 16 : 32;
        memcpy(k->key, buf, k->key_n);
        memcpy(k->iv, buf+32, 12);
        rc = tls13_keys_setup(k);
    }
    steer_wipe(buf, sizeof(buf));
    return rc;
}

void xs_datagrams_stop(struct xs_datagrams *d) {
    tls13_keys_free(&d->tx);
    tls13_keys_free(&d->rx);
    steer_wipe(d, sizeof(*d));
}

int xs_tun_datagrams(struct xs_datagrams *d, const uint8_t tx[32], const uint8_t rx[32],
                     enum tls13_aead cipher, uint64_t until) {
    const char label[]="xsteer/2 xtun datagram";
    memset(d,0,sizeof *d);
    if (dg_key(&d->tx,tx,cipher,label) || dg_key(&d->rx,rx,cipher,label)) {
        xs_datagrams_stop(d);
        return -1;
    }
    d->service=1;
    d->until=until;
    return 0;
}

int xs_datagrams_start(struct xs_datagrams *d, const struct xs_session *s) {
    memset(d, 0, sizeof(*d));
    if (s->channel.mask != XS_LOSSLESS || s->channel.mode ||
        dg_key(&d->tx, s->et.root, s->tx.aead,"xsteer/2 xlossless") || dg_key(&d->rx, s->er.root, s->rx.aead,"xsteer/2 xlossless")) {
        xs_datagrams_stop(d);
        return -1;
    }
    d->until = s->channel.until;
    d->service=5;
    return 0;
}

/* Нагрузка начинается на смещении 16, за ней нужно место для тега. */
int xs_datagram_seal(struct xs_datagrams *d, uint8_t *packet, size_t n) {
    if ((uint64_t)time(NULL)>=d->until) return XS_DG_EXPIRED;
    if (!n || n > (d->wide && d->service==1 ? 1218u : 1100u) || d->seq == UINT64_MAX) return XS_DG_INVALID;
    d->seq++;
    for (int i = 0; i < 8; i++) packet[7-i] = (uint8_t)(d->seq >> (i*8));
    xs_frame_put(packet + 8, d->service, 1, 0);
    return tls13_aead_seal(&d->tx, d->seq, packet, 8, packet+8, n+8, packet+16+n);
}

int xs_datagram_open(struct xs_datagrams *d, uint8_t *packet, size_t n) {
    if (n <= 32 || n > (d->wide && d->service==1 ? 1250u : 1132u)) return XS_DG_INVALID;
    if ((uint64_t)time(NULL)>=d->until) return XS_DG_EXPIRED;
    uint64_t seq = 0;
    for (int i = 0; i < 8; i++) seq = (seq << 8) | packet[i];
    if (!seq) return XS_DG_INVALID;
    uint64_t word=seq/64, bit=UINT64_C(1)<<(seq%64);
    if (seq<=d->top) {
        if (d->top-seq>=XS_DG_WINDOW) return XS_DG_LATE;
        if (d->seen[word%XS_DG_WORDS]&bit) return XS_DG_DUPLICATE;
    }
    if (tls13_aead_open(&d->rx,seq,packet,8,packet+8,n-8)) return XS_DG_AUTH;
    if (xs_frame_read(packet+8,n-24,d->service,1,0)) return XS_DG_INVALID;
    /* Кольцо с дополнительным словом для двух неполных краёв.
     * Продвигаем только после проверки тега и заголовка. */
    if (seq>d->top) {
        uint64_t old=d->top/64;
        if (word-old>=XS_DG_WORDS) memset(d->seen,0,sizeof d->seen);
        else while (old<word) d->seen[++old%XS_DG_WORDS]=0;
        d->top=seq;
    }
    d->seen[word%XS_DG_WORDS]|=bit;
    return 0;
}

/* Номера внутри 09/0a независимы от счётчика AEAD. */
void xs_probe_make(struct xs_datagrams *d,uint8_t *probe,long long now) {
    struct xs_xloss *p=&d->path;
    memset(probe,0,1209);
    probe[0]=9;
    if (++p->probe-p->echo>4) p->blocked=1;
    for (unsigned i=0;i<8;i++) probe[8-i]=(uint8_t)(p->probe>>(8*i));
    p->due=now+500;
}

static uint16_t estimate_loss(struct xs_datagrams *d,long long now) {
    struct xs_xloss *p=&d->path;
    uint64_t span=d->top-p->last;
    if (!p->started || now-p->since>3000) {
        p->started=1;
        p->since=now;
        p->last=d->top;
        p->delivered=p->estimate=0;
    } else if (span>=128 && now-p->since>=500) {
        uint64_t tail=span/4>1024 ? 1024 : span/4, carry=0;
        for (uint64_t n=d->top;n>d->top-tail;n--)
            carry+=(d->seen[n/64%XS_DG_WORDS]>>(n%64))&1;
        span-=tail;
        uint64_t got=p->delivered>carry ? p->delivered-carry : 0;
        /* ceil(1000*got/span) без переполнения при скачке номера. */
        uint16_t value=got>=span ? 1 : !got ? 1001 :
            (uint16_t)(1000-((1000*got-1)/span));
        p->estimate=p->estimate>1 ? (3*p->estimate+value)/4 : value;
        p->last=d->top-tail;
        p->delivered=carry;
        p->since=now;
    }
    return p->estimate;
}

/* Вызывается ровно один раз после открытия каждой DATAGRAM XLD1.
 * 0 — данные, 1 — эхо обработано, 2 — требуется отправить ответ. */
int xs_probe_control(struct xs_datagrams *d,const uint8_t *b,size_t n,long long now,uint8_t *reply) {
    struct xs_xloss *p=&d->path;
    p->delivered++;
    if (n==1209 && b[0]==9) {
        uint16_t report=estimate_loss(d,now);
        reply[0]=10;
        memcpy(reply+1,b+1,8);
        reply[9]=report>>8;
        reply[10]=(uint8_t)report;
        return 2;
    }
    if (n!=11 || b[0]!=10) return 0;
    uint64_t id=0;
    for (unsigned i=1;i<=8;i++) id=(id<<8)|b[i];
    unsigned loss=256u*b[9]+b[10];
    if (id>p->echo && id<=p->probe && p->probe-id<4 && loss<=1001) {
        p->echo=id;
        p->measured=loss;
        p->blocked=0;
        if (loss) p->initial_until=0;
    }
    return 1;
}
