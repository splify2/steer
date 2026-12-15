/* Обрамление amneziawg-go 1015ffb. Заголовок H входит в MAC в том
 * виде, в каком его выбрали. S — перед сообщением, случайный хвост
 * рукопожатия — за MAC. У данных дополнение внутри AEAD. */
#include <stdlib.h>
#include "awgwire.h"

/* Как fastrandn в Go. Выбор из диапазона не заменяет получение ключа или nonce. */
uint32_t aw_pick(uint32_t lo, uint32_t hi) {
    uint32_t x;
    if (lo>=hi || aw_random(&x,sizeof x)) return lo;
    return lo+((uint64_t)x*(hi-lo+1)>>32);
}
static const unsigned sizes[]={148,92,64,32};
static void macs(struct aw_ctx *d, int i, uint8_t *m, size_t n) {
    struct aw_peer *p=&d->peer[i];
    uint8_t key[32];
    aw_label(key,"mac1----",d->conf->peer[i].pub);
    aw_blake(m+n-32,16,key,32,m,n-32);
    memcpy(p->mac1,m+n-32,16);
    p->mac_index=aw_get(m+4);
    if (p->cookie_until>d->now) aw_blake(m+n-16,16,p->cookie,16,m,n-16);
    else memset(m+n-16,0,16);
}
static int junk(struct aw_ctx *d, const struct sockaddr_storage *ep, socklen_t sl) {
    const struct awg_conf *c=d->conf;
    if (!c->u16[AWG_JC] && !c->istr[0] && !c->istr[1] && !c->istr[2] && !c->istr[3] && !c->istr[4]) return 0;
    uint8_t *b=malloc(AW_UDP);
    if (!b) return -1;
    int bad=0;
    for (int i=0;i<5;i++) if (c->istr[i]) {
        size_t n;
        int rc=aw_cps(c->istr[i],b,&n);
        if (rc<0) { bad=1; break; }
        if (!rc) d->send(d->arg,ep,sl,b,n);
    }
    unsigned lo=c->u16[AWG_JMIN], hi=c->u16[AWG_JMAX];
    for (int j=0;!bad && j<c->u16[AWG_JC];j++) {
        size_t n=hi>lo?aw_pick(lo,hi-1):lo;
        if (aw_random(b,n)) { bad=1; break; }
        d->send(d->arg,ep,sl,b,n);
    }
    free(b);
    return bad?-1:0;
}
int aw_send(struct aw_ctx *d, int i, int type, size_t n, const struct sockaddr_storage *ep, socklen_t sl) {
    const struct awg_conf *c=d->conf;
    size_t pad=c->u16[AWG_S1+type-1], total=pad+n;
    uint8_t *m=d->buf+pad;
    uint64_t h=c->h[type-1];
    if (!sl || total>AW_UDP || aw_random(d->buf,pad)) return -1;
    aw_put(m,aw_pick((uint32_t)h,h>>32));
    if (type<3) macs(d,i,m,n);
    if (d->hpk && sc_chacha_xor(d->sec->hpk,d->buf,m,type==4?16:n)) return -1;
    if (type<4) {
        static const uint8_t zero[32];
        size_t tail=type==1 && !aw_equal(d->sec->relay[i],zero,32)?c->peer[i].relay_len:0;
        size_t win=type==3?500:d->peer[i].window;
        size_t extra=c->u8v[AWG_RANDOM_TRAILERS] && win>total+tail?aw_pick(0,win-total-tail-1):0;
        if (total+tail+extra>AW_UDP || aw_random(d->buf+total,extra)) return -1;
        total+=extra;
        if (tail) {
            memcpy(d->buf+total,d->sec->path[i],tail);
            if (sc_chacha_xor(d->sec->relay[i],d->buf,d->buf+total,tail)) return -1;
            total+=tail;
        }
        if (type==1 && junk(d,ep,sl)) return -1;
    }
    d->send(d->arg,ep,sl,d->buf,total);
    return 0;
}
int aw_unpack(struct aw_ctx *d, uint8_t **buf, size_t *n) {
    if (*n<32 || *n>AW_UDP) return 0;
    const struct awg_conf *c=d->conf;
    uint8_t mask[4]={0};
    if (d->hpk && sc_chacha_xor(d->sec->hpk,*buf,mask,4)) return 0;
    for (int i=0;i<4;i++) {
        size_t pad=c->u16[AWG_S1+i], want=pad+sizes[i];
        if (*n<want || (i<3 && !c->u8v[AWG_RANDOM_TRAILERS] && *n!=want)) continue;
        uint8_t *m=*buf+pad;
        uint32_t t=aw_get(m)^aw_get(mask);
        if (t<(uint32_t)c->h[i] || t>c->h[i]>>32) continue;
        if (d->hpk && sc_chacha_xor(d->sec->hpk,*buf,m,i==3?16:sizes[i])) return 0;
        *buf=m; *n=i==3?*n-pad:sizes[i];
        return i+1;
    }
    return 0;
}
