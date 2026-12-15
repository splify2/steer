/* Сеансы WireGuard, без сокетов и потоков. Маршрут к пиру и проверка
 * источника на приёме — один поиск самого длинного префикса AllowedIPs.
 * Старый сеанс принимает опоздавшие пакеты, ответчик переключает ключи
 * лишь по первому подлинному пакету нового сеанса. */
#include <limits.h>
#include <stdlib.h>
#include "awgwire.h"

static unsigned interval(uint32_t r, unsigned def) {
    unsigned v=r?aw_pick(r&65535,r>>16):def;
    return v?v:1;
}
static unsigned seconds(const struct aw_ctx *d, int k, int def) {
    return interval(d->conf->r16[k],def)*1000;
}
static void state(struct aw_ctx *d, int up) {
    if (up==d->up) return;
    d->up=up;
    if (d->state) d->state(d->arg,up?d->conf->mtu:0);
}
/* Отказ одного префикса не должен снимать маршрут у остальных.
 * Без обмена нет основания объявить молчащий пир недоступным. */
static void no_reply(struct aw_ctx *d, int i) {
    d->peer[i].offline=1;
    for (size_t j=0;j<d->conf->peer_n;j++)
        if (d->conf->peer[j].aip_n && !d->peer[j].offline) return;
    state(d,0);
}
static void traversal(struct aw_ctx *d, int i, int sending) {
    struct aw_peer *p=&d->peer[i];
    uint32_t ka=d->conf->peer[i].keepalive;
    if (ka) p->persistent=d->now+1000*interval(ka,0);
    if (sending) { p->ack=0; p->ack_again=0; }
    else p->silence=0;
}
static void roam(struct aw_ctx *d, int i, const struct sockaddr_storage *ep, socklen_t sl) {
    struct awg_peer *pe=&d->conf->peer[i];
    pe->ep=*ep; pe->ep_len=sl;
    traversal(d,i,0);
}
static uint32_t new_index(struct aw_ctx *d) {
    for (int j=0;j<16;j++) {
        uint32_t x;
        if (aw_random(&x,4)) return 0;
        if (!x) continue;
        size_t i;
        for (i=0;i<d->conf->peer_n;i++) {
            struct aw_peer *p=&d->peer[i];
            if (p->hs.index==x || p->current.local==x || p->prev.local==x || p->next.local==x) break;
        }
        if (i==d->conf->peer_n) return x;
    }
    return 0;
}
static void initiate(struct aw_ctx *d, int i) {
    struct aw_peer *p=&d->peer[i];
    struct awg_peer *pe=&d->conf->peer[i];
    if (p->retry || !pe->ep_len) return;
    if (d->now<p->earliest) { p->retry=p->earliest; return; }
    uint8_t *m=d->buf+d->conf->u16[AWG_S1];
    uint32_t idx=new_index(d);
    if (!idx || aw_init_msg(d,i,idx,m) || aw_send(d,i,1,148,&pe->ep,pe->ep_len)) {
        d->failed=1;
        return;
    }
    if (!p->attempts) p->max_attempts=interval(d->conf->r16[AWG_MAX_HS],18);
    p->attempts++;
    traversal(d,i,1);
    p->retry=d->now+seconds(d,AWG_REKEY_TIMEOUT,5)+aw_pick(0,333);
    unsigned min=d->conf->r16[AWG_REKEY_TIMEOUT]&65535;
    p->earliest=d->now+(min?min:5)*1000;
}
static int usable(struct aw_ctx *d, struct aw_keys *k) {
    return k->local && d->now<k->expire && k->counter<AW_LIMIT;
}
static void transport(struct aw_ctx *d, int i, const uint8_t *ip, size_t n) {
    struct aw_peer *p=&d->peer[i];
    struct aw_keys *k=&p->current;
    const struct awg_conf *c=d->conf;
    const struct awg_peer *pe=&c->peer[i];
    if (!usable(d,k)) { initiate(d,i); return; }
    size_t s=c->u16[AWG_S4], size=s+32+n, extra;
    if (size>p->window) p->window=size;
    size_t room=p->window-size;
    uint32_t add=c->r16[AWG_CPA];
    if (add) {
        extra=aw_pick(add&65535,add>>16);
        if (extra>room) extra=room;
    } else if (c->u8v[AWG_RANDOM_TRAILERS]) extra=room?aw_pick(0,room-1):0;
    else {
        extra=(-n)&15;
        if (n+extra>(size_t)c->mtu) extra=c->mtu-n;
    }
    uint8_t *m=d->buf+s;
    uint64_t counter=k->counter++;
    aw_put(m+4,k->remote); aw_put(m+8,counter); aw_put(m+12,counter>>32);
    if (n) memcpy(m+16,ip,n);
    memset(m+16+n,0,extra);
    if (aw_crypt(1,k->tx,NULL,counter,m+16,n+extra) || aw_send(d,i,4,32+n+extra,&pe->ep,pe->ep_len)) {
        d->failed=1;
        return;
    }
    traversal(d,i,1);
    if (n && !p->silence) {
        unsigned hi=c->r16[AWG_KA_TIMEOUT]>>16;
        p->silence=d->now+1000*(hi?hi:10)+seconds(d,AWG_REKEY_TIMEOUT,5)+aw_pick(0,333);
    }
    if ((k->initiator && d->now>=k->refresh_tx) || k->counter>UINT64_C(1)<<60) initiate(d,i);
}
static void flush(struct aw_ctx *d, int i, int send) {
    struct aw_peer *p=&d->peer[i];
    while (p->head) {
        struct aw_packet *q=p->head;
        p->head=q->next;
        if (send) transport(d,i,q->ip,q->n);
        steer_wipe(q->ip,q->n);
        free(q);
    }
    p->tail=NULL; p->queued=0;
}
static void lifetime(struct aw_ctx *d, struct aw_keys *k) {
    k->refresh_tx=d->now+seconds(d,AWG_REKEY_AFTER,120);
    unsigned ka=d->conf->r16[AWG_KA_TIMEOUT]&65535, rt=d->conf->r16[AWG_REKEY_TIMEOUT]&65535;
    k->refresh_rx=d->now+seconds(d,AWG_REJECT_AFTER,180)-1000*((ka?ka:10)+(rt?rt:5));
    unsigned hi=d->conf->r16[AWG_REJECT_AFTER]>>16;
    k->expire=d->now+1000*(hi?hi:180);
}
static void promote(struct aw_ctx *d, int i, struct aw_keys *k) {
    struct aw_peer *p=&d->peer[i];
    p->prev=p->current; p->current=*k;
    steer_wipe(&p->next,sizeof p->next);
    steer_wipe(&p->hs,sizeof p->hs);
    p->retry=0; p->attempts=0; p->offline=0;
    state(d,1);
    if (p->head) flush(d,i,1);
    else if (p->current.initiator) transport(d,i,NULL,0); /* подтверждение */
}
static size_t ip_length(const uint8_t *ip, size_t n) {
    if (!n) return 0;
    if (ip[0]>>4==4 && n>=20) {
        size_t len=ip[2]*256+ip[3], ihl=(ip[0]&15)*4;
        if (ihl>=20 && len>=ihl && len<=n) return len;
    } else if (ip[0]>>4==6 && n>=40) {
        size_t len=40+ip[4]*256+ip[5];
        if (len<=n) return len;
    }
    return 0;
}
static int route(const struct awg_conf *c, const uint8_t *ip, int src) {
    int v4=ip[0]>>4==4, best=-1, found=-1;
    const uint8_t *addr=ip+(v4?(src?12:16):(src?8:24));
    for (size_t i=0;i<c->peer_n;i++) {
        const struct awg_peer *p=&c->peer[i];
        for (size_t j=0;j<p->aip_n;j++) {
            const struct awg_prefix *a=&c->aips[p->aip_first+j];
            if (a->family!=(v4?AF_INET:AF_INET6) || a->cidr<best) continue;
            unsigned bytes=a->cidr/8, bits=a->cidr%8;
            if (memcmp(a->addr,addr,bytes)) continue;
            if (bits && (a->addr[bytes]^addr[bytes])>>(8-bits)) continue;
            best=a->cidr; found=i;
        }
    }
    return found;
}
void aw_out(struct aw_ctx *d, const uint8_t *ip, size_t n) {
    if (!n || n>(size_t)d->conf->mtu || ip_length(ip,n)!=n) return;
    int i=route(d->conf,ip,0);
    if (i<0 || !d->conf->peer[i].ep_len) return;
    struct aw_peer *p=&d->peer[i];
    if (usable(d,&p->current)) { transport(d,i,ip,n); return; }
    if (p->queued<32) {
        struct aw_packet *q=malloc(sizeof *q+n);
        if (q) {
            q->next=NULL; q->n=n; memcpy(q->ip,ip,n);
            if (p->tail) p->tail->next=q;
            else p->head=q;
            p->tail=q; p->queued++;
        }
    }
    initiate(d,i);
}

/* Кольцо из 128 слов, окно 8128 номеров (replay.Filter в Go).
 * Меняем его только после проверки тега. */
static int accept_counter(struct aw_keys *k, uint64_t x) {
    uint64_t word=x>>6;
    if (x>k->top) {
        uint64_t first=k->top>>6;
        if (word-first>128) first=word-128;
        while (first<word) k->seen[(++first)&127]=0;
        k->top=x;
    } else if (k->top-x>AW_WINDOW-64) return 0;
    uint64_t bit=UINT64_C(1)<<(x&63);
    if (k->seen[word&127]&bit) return 0;
    k->seen[word&127]|=bit;
    return 1;
}
static void receive_data(struct aw_ctx *d, uint8_t *m, size_t n, const struct sockaddr_storage *ep, socklen_t sl) {
    uint32_t index=aw_get(m+4);
    uint64_t ctr=aw_get(m+8) | (uint64_t)aw_get(m+12)<<32;
    if (!index || ctr>=AW_LIMIT) return;
    for (size_t i=0;i<d->conf->peer_n;i++) {
        struct aw_peer *p=&d->peer[i];
        struct aw_keys *k=p->current.local==index?&p->current:p->next.local==index?&p->next:&p->prev;
        if (k->local!=index) continue;
        if (d->now>=k->expire || aw_crypt(0,k->rx,NULL,ctr,m+16,n-32) || !accept_counter(k,ctr)) return;
        roam(d,i,ep,sl);
        if (k==&p->next) { promote(d,i,k); k=&p->current; }
        p->offline=0;
        state(d,1);
        size_t size=d->conf->u16[AWG_S4]+n-16;
        if (size>p->window) p->window=size;
        if (k==&p->current && k->initiator && d->now>=k->refresh_rx) {
            k->refresh_rx=INT64_MAX;
            initiate(d,i);
        }
        if (n==32) return;
        size_t len=ip_length(m+16,n-32);
        if (!len || len>(size_t)d->conf->mtu || route(d->conf,m+16,1)!=(int)i) return;
        if (!p->ack) p->ack=d->now+seconds(d,AWG_KA_TIMEOUT,10);
        else p->ack_again=1;
        d->deliver(d->arg,m+16,len);
        return;
    }
}
static void cookie_reply(struct aw_ctx *d, const uint8_t *m) {
    uint32_t index=aw_get(m+4);
    for (size_t i=0;index && i<d->conf->peer_n;i++) {
        struct aw_peer *p=&d->peer[i];
        if (index!=p->mac_index) continue;
        uint8_t key[32], cookie[16];
        aw_label(key,"cookie--",d->conf->peer[i].pub);
        if (!sc_xchacha_open(key,m+8,p->mac1,16,m+32,32,cookie)) {
            memcpy(p->cookie,cookie,16);
            p->cookie_until=d->now+120000;
            p->mac_index=0;
        }
        steer_wipe(cookie,sizeof cookie);
        return;
    }
}
/* Под нагрузкой просим подтвердить адрес до дорогого X25519.
 * Формат src локален, инициатору передаётся только закрытый cookie. */
static int checked(struct aw_ctx *d, uint8_t *m, size_t n, const struct sockaddr_storage *ep, socklen_t sl) {
    uint8_t key[32], mac[16], cookie[16];
    aw_label(key,"mac1----",d->pub);
    aw_blake(mac,16,key,32,m,n-32);
    if (!aw_equal(mac,m+n-32,16)) return 0;
    if (d->now>=d->load_until) { d->count=0; d->load_until=d->now+1000; }
    if (++d->count<=32) return 1;
    if (d->count>128) return 0;
    if (d->conf->u8v[AWG_DISABLE_COOKIES]) return 1;
    if (d->now>=d->secret_until) {
        if (aw_random(d->secret,32)) return 0;
        d->secret_until=d->now+120000;
    }
    aw_blake(cookie,16,d->secret,32,ep,sl);
    aw_blake(mac,16,cookie,16,m,n-16);
    if (aw_equal(mac,m+n-16,16)) return 1;
    uint8_t *r=d->buf+d->conf->u16[AWG_S3];
    memcpy(r+4,m+4,4);
    aw_label(key,"cookie--",d->pub);
    if (!aw_random(r+8,24) && !sc_xchacha_seal(key,r+8,m+n-32,16,cookie,16,r+32))
        aw_send(d,0,3,64,ep,sl);
    steer_wipe(cookie,sizeof cookie);
    return 0;
}
void aw_in(struct aw_ctx *d, uint8_t *m, size_t n, const struct sockaddr_storage *ep, socklen_t sl) {
    if (!sl || sl>sizeof *ep) return;
    int type=aw_unpack(d,&m,&n);
    if (!type) return;
    if (type==4) { receive_data(d,m,n,ep,sl); return; }
    if (type==3) { cookie_reply(d,m); return; }
    if (!checked(d,m,n,ep,sl)) return;
    struct aw_keys k={0};
    if (type==1) {
        uint32_t index=new_index(d);
        if (!index) return;
        uint8_t *reply=d->buf+d->conf->u16[AWG_S2];
        int i=aw_reply_msg(d,m,index,reply,&k);
        if (i>=0) {
            lifetime(d,&k);
            d->peer[i].next=k;
            roam(d,i,ep,sl);
            if (aw_send(d,i,2,92,ep,sl)) d->failed=1;
            traversal(d,i,1);
        }
    } else {
        uint32_t index=aw_get(m+8);
        for (size_t i=0;index && i<d->conf->peer_n;i++) {
            if (d->peer[i].hs.index!=index || aw_finish(d,i,m,&k)) continue;
            lifetime(d,&k);
            roam(d,i,ep,sl);
            promote(d,i,&k);
            break;
        }
    }
    steer_wipe(&k,sizeof k);
}

int aw_start(struct aw_ctx *d, struct awg_conf *c, const struct awg_secrets *s) {
    char err[160];
    d->conf=c; d->sec=s;
    if (aw_validate(c,s,err,sizeof err) || sc_x25519_base(d->pub,s->priv)) return -1;
    uint8_t tmp[32]={0};
    d->hpk=!aw_equal(tmp,s->hpk,32);
    for (size_t i=0;i<c->peer_n;i++) {
        struct aw_peer *p=&d->peer[i];
        if (aw_equal(d->pub,c->peer[i].pub,32) || sc_x25519(tmp,s->priv,c->peer[i].pub)) return -1;
        steer_wipe(tmp,sizeof tmp);
        p->window=500;
        if (c->peer[i].keepalive && c->peer[i].ep_len) p->persistent=d->now?d->now:1;
    }
    state(d,1);
    return 0;
}
void aw_close(struct aw_ctx *d) {
    if (d->conf) for (size_t i=0;i<d->conf->peer_n;i++) flush(d,i,0);
    steer_wipe(d,sizeof *d);
}
void aw_rebind(struct aw_ctx *d) {
    for (size_t i=0;i<d->conf->peer_n;i++) {
        struct aw_peer *p=&d->peer[i];
        p->cookie_until=0;
        if (p->retry || p->persistent || p->silence) {
            p->retry=0;
            initiate(d,i);
        }
    }
}
/* Нет периодического тика. В покое остаётся только срок удаления ключа
 * и, когда его явно заказали, PersistentKeepalive. Ответ на принятые
 * данные — подтверждение WG. Для серии возможен ещё один ответ. */
int aw_tick(struct aw_ctx *d) {
    int64_t next=INT64_MAX;
    for (size_t i=0;i<d->conf->peer_n;i++) {
        struct aw_peer *p=&d->peer[i];
        struct aw_keys *keys[]={&p->prev,&p->current,&p->next};
        for (int j=0;j<3;j++) {
            struct aw_keys *k=keys[j];
            if (!k->local) continue;
            if (d->now>=k->expire) steer_wipe(k,sizeof *k);
            else if (k->expire<next) next=k->expire;
        }
        if (p->retry && p->retry<=d->now) {
            p->retry=0;
            if (p->attempts>=3) no_reply(d,i);
            if (p->attempts>p->max_attempts+1) {
                flush(d,i,0);
                steer_wipe(&p->hs,sizeof p->hs);
                p->attempts=0;
                no_reply(d,i);
            } else initiate(d,i);
        }
        if (p->silence && p->silence<=d->now) { p->silence=0; initiate(d,i); }
        if ((p->persistent && p->persistent<=d->now) || (p->ack && p->ack<=d->now)) {
            int again=p->ack_again && p->ack && p->ack<=d->now;
            p->persistent=p->ack=0;
            transport(d,i,NULL,0);
            if (again) p->ack=d->now+seconds(d,AWG_KA_TIMEOUT,10);
        }
        int64_t deadlines[]={p->retry,p->silence,p->persistent,p->ack};
        for (int j=0;j<4;j++) if (deadlines[j] && deadlines[j]<next) next=deadlines[j];
    }
    if (next==INT64_MAX) return -1;
    return next<=d->now?0:next-d->now>INT_MAX?INT_MAX:(int)(next-d->now);
}
