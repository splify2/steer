/* Измеряем по признанным другой стороной байтам. Скорость в кбит/с,
 * задержка в мкс. Горячий путь пакета измерений не делает. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdlib.h>
#include <pthread.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "xspath.h"
#include "xsipc.h"
#include "reality.h"
#include "wipe.h"

static uint32_t get32(const uint8_t *b) {
    uint32_t v;
    memcpy(&v, b, 4);
    return ntohl(v);
}
static uint64_t get64(const uint8_t *b) { return ((uint64_t)get32(b) << 32) | get32(b+4); }
static uint32_t min32(uint32_t a, uint32_t b) { return a < b ? a : b; }
static uint32_t max32(uint32_t a, uint32_t b) { return a > b ? a : b; }
static uint32_t clamp32(uint64_t a) { return a > UINT32_MAX ? UINT32_MAX : (uint32_t)a; }

uint64_t xp_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec*1000000 + (uint64_t)t.tv_nsec/1000;
}

uint32_t xp_cpu(enum tls13_aead cipher) {
    static uint32_t rate[3];
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&lock);
    if (!rate[cipher]) {
        struct tls13_keys k = { .aead = cipher, .key_n = cipher == TLS13_AEAD_AES128 ? 16 : 32 };
        uint8_t buf[1416] = {0};
        if (!xc_random(k.key, k.key_n) && !tls13_keys_setup(&k)) {
            uint64_t start = xp_us();
            for (unsigned i = 1; i <= 512; i++) {
                if (tls13_aead_seal(&k, i, buf, 0, buf, 1400, buf+1400)) break;
                if (i%16) continue;
                uint64_t us = xp_us() - start;
                if (i == 512 || us >= 3000) {
                    rate[cipher] = clamp32(i*UINT64_C(11200000)/(us ? us : 1));
                    break;
                }
            }
        }
        tls13_keys_free(&k);
        steer_wipe(&k, sizeof(k));
    }
    uint32_t v = rate[cipher];
    pthread_mutex_unlock(&lock);
    return v;
}

void xp_encode(uint8_t *b, const struct xp_report *r) {
    uint32_t words[] = { (uint32_t)(r->received>>32), (uint32_t)r->received,
        r->cap.cpu, r->cap.uplink, r->cap.limit, r->cap.busy, r->rate, r->rtt, r->loss,
        r->bottleneck, r->kind, r->confidence, r->shelf, r->action, r->result, r->ip, r->port, r->transport };
    for (size_t i = 0; i < XP_SIZE/4; i++) {
        uint32_t v = htonl(words[i]);
        memcpy(b+i*4, &v, 4);
    }
}
int xp_decode(struct xp_report *r, const uint8_t *b, size_t n) {
    if (n != XP_SIZE) return -1;
    *r = (struct xp_report){ get64(b), {get32(b+8),get32(b+12),get32(b+16),get32(b+20)},
        get32(b+24),get32(b+28),get32(b+32),get32(b+36),get32(b+40),get32(b+44),get32(b+48),
        get32(b+52),get32(b+56),get32(b+60),get32(b+64),get32(b+68), {0} };
    return r->kind > 3 || r->confidence > 100 || r->loss > 1000 || r->port > 65535 ||
           r->transport > 2 || r->action > 3 ? -1 : 0;
}
uint32_t xp_available(struct xp_cap c) {
    uint32_t up = c.limit ? c.limit : c.uplink;
    return up > c.busy ? min32(c.cpu, up - c.busy) : 0;
}
static int saturated(struct xp_cap c, uint64_t rate) {
    return (c.cpu && rate*10 >= (uint64_t)c.cpu*9) ||
           (c.limit && (rate+c.busy)*10 >= (uint64_t)c.limit*9);
}
static int occupied(struct xp_cap c) {
    return c.busy>=256 && (!c.limit || (uint64_t)c.busy*4>=c.limit);
}

/* В каждой двухсекундной ячейке остаётся последний пригодный RTT.
 * Для третьей порядковой статистики достаточно трёх минимумов. */
static uint32_t baseline(struct xp_detector *d, uint64_t now, uint32_t rtt) {
    uint64_t tick=now/2000;
    for (uint64_t i=d->at/2000+1;i<=tick;i++) d->rtt[i%150]=0;
    if (rtt) d->rtt[tick%150]=rtt;
    uint32_t a=0,b=0,c=0;
    for (unsigned i=0;i<150;i++) {
        uint32_t x=d->rtt[i];
        if (!x) continue;
        if (!a || x<a) { c=b; b=a; a=x; }
        else if (!b || x<b) { c=b; b=x; }
        else if (!c || x<c) c=x;
    }
    return c;
}
static int sustained(struct xp_series *s, uint64_t now, int bad) {
    if (!bad) { *s=(struct xp_series){0}; return 0; }
    if (!s->count) s->start=now;
    if (s->count<12) s->count++;
    return s->count>=12 && now-s->start>=30000;
}
uint64_t xp_series_start(const struct xp_detector *d) {
    return d->reason==XP_LOSS ? d->loss.start : d->delay.start;
}
int xp_due(const struct xp_detector *d,uint64_t now,uint64_t chosen,uint64_t retry,int pinned) {
    return !pinned && d->reason && now>=chosen && now-chosen>=60000 &&
           now>=retry && now>=d->at && now-d->at<=6000;
}
uint64_t xp_retry(uint64_t now,uint32_t probe_ms) {
    return now+max32(30000,probe_ms);
}

void xp_classify(struct xp_detector *d, struct xp_report *r, struct xp_cap remote, uint64_t now) {
    if (now<d->at || now-d->at>6000) memset(d,0,sizeof *d);
    if (!d->pos) d->at=now;
    int limit=saturated(r->cap,r->rate) || saturated(remote,r->rate);
    int busy=occupied(r->cap) || occupied(remote);
    int clear=!limit && !busy;
    uint32_t base=baseline(d,now,clear ? r->rtt : 0);
    d->at=now;
    int high=r->rtt>=180000 || (base && r->rtt>=(uint64_t)base+max32(40000,base/2));
    int delay=sustained(&d->delay,now,clear && high);
    int loss=sustained(&d->loss,now,clear && r->loss>=20 && r->rate>=32);
    d->reason=loss ? XP_LOSS : delay ? XP_DELAY : XP_NONE;

    d->window[d->pos++ % 6]=(struct xp_quality){r->rate,r->rtt,r->loss};
    uint32_t lo=UINT32_MAX, hi=0, peak=0, lost=0, low=0;
    for (unsigned i=0;i<6;i++) {
        struct xp_quality p=d->window[i];
        lo=min32(lo,p.rate);
        hi=max32(hi,p.rate);
        peak=max32(peak,p.rtt);
        if (p.rtt && (!low || p.rtt<low)) low=p.rtt;
        lost+=p.loss!=0;
    }
    unsigned next=XP_UNKNOWN, confidence=0;
    if (lo>=256 && r->rtt) {
        if (limit) {
            next=XP_ENDPOINT;
            confidence=90;
        } else if (d->reason) {
            next=XP_CONGESTION;
            confidence=loss && delay ? 95 : 90;
        } else if (!busy) {
            if (!base) base=low;
            if ((uint64_t)hi*100<=(uint64_t)lo*112 &&
                peak<=(uint64_t)base+max32(5000,base/5) && lost>=2 &&
                min32(xp_available(r->cap),xp_available(remote))>=(uint64_t)hi*2) {
                next=XP_SHELF;
                confidence=lost>=4 ? 95 : 80;
            }
        }
    }
    d->streak=next==XP_SHELF ? d->streak+1 : 0;
    if (next==XP_SHELF && d->streak<2) next=XP_UNKNOWN;
    if (next) {
        d->kind=next;
        d->confidence=confidence;
        d->misses=0;
        d->shelf=next==XP_SHELF ? lo+(hi-lo)/2 : 0;
    } else if (++d->misses>=3 || (d->kind==XP_CONGESTION && (busy || r->rate<256))) {
        d->kind=d->confidence=d->shelf=0;
    } else d->confidence/=2;
    r->kind=d->kind;
    r->confidence=d->confidence;
    r->shelf=d->shelf;
}

uint32_t xp_stamp(struct xp_clock *c,uint64_t us) {
    uint32_t id=++c->seq;
    c->sent[id%8]=us;
    return id;
}
int xp_rtt(struct xp_clock *c,uint32_t id,uint64_t us,uint32_t *rtt) {
    if (id<=c->reply || id>c->seq) return -1;
    c->reply=id;
    uint64_t start=c->sent[id%8];
    *rtt=c->seq-id<8 && us>=start ? max32(1,clamp32(us-start)) : 0;
    return 0;
}
uint32_t xp_loss(struct xp_stats prev,struct xp_stats next) {
    if (next.sent<=prev.sent || next.lost<=prev.lost) return 0;
    return min32(1000,max32(1,clamp32((next.lost-prev.lost)*1000/(next.sent-prev.sent))));
}
void xp_measure(struct xp_meter *m, struct xp_report *r, uint64_t now, uint64_t ack,
                uint64_t received, struct xp_stats stats) {
    uint64_t ms=now-m->at;
    r->received=received;
    r->rate=r->loss=0;
    if (m->started && ms && ms<=6000 && ack>=m->ack && received>=m->received) {
        uint64_t a=ack-m->ack, b=received-m->received;
        m->outgoing=clamp32(a*8/ms);
        r->rate=clamp32((a>b?a:b)*8/ms);
        r->loss=xp_loss(m->prev,stats);
    } else memset(m,0,sizeof *m);
    m->started=1;
    m->at=now;
    m->ack=ack;
    m->received=received;
    m->prev=stats;
    r->rtt=stats.rtt;
    if (++m->age>=150 || r->rate>m->peak) { m->peak=r->rate; m->age=0; }
    r->bottleneck=stats.estimate ? stats.estimate : m->peak;
}
void xp_capacity(struct xp_capacity *state,struct xp_cap *c,unsigned slot,uint32_t out,uint32_t rate,uint64_t now) {
    static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
    static struct xp_capacity hub;
    if (!state) state=&hub;
    if (slot>=XS_PEERS_MAX*XS_CONNS_MAX) return;
    pthread_mutex_lock(&lock);
    state->path[slot].out=out;
    state->path[slot].rate=rate;
    state->path[slot].at=now;
    uint64_t sum=0,busy=0;
    for (unsigned i=0;i<XS_PEERS_MAX*XS_CONNS_MAX;i++) {
        if (now-state->path[i].at>=6000) continue;
        sum+=state->path[i].out;
        if (i!=slot) busy+=state->path[i].rate;
    }
    if (sum>state->peak || now-state->at>=300000) {
        state->peak=clamp32(sum);
        state->at=now;
    }
    c->uplink=state->peak;
    c->busy=clamp32(busy);
    pthread_mutex_unlock(&lock);
}
static int valid_sni(const char *name, size_t size) {
    if (!strcmp(name,"xst") || (size>=4 && !strcmp(name+size-4,".xst"))) return 0;
    struct in_addr v4;
    struct in6_addr v6;
    if (inet_pton(AF_INET,name,&v4)==1)
        return v4.s_addr!=0 && !IN_MULTICAST(ntohl(v4.s_addr));
    if (inet_pton(AF_INET6,name,&v6)==1) {
        char canon[INET6_ADDRSTRLEN];
        return !IN6_IS_ADDR_UNSPECIFIED(&v6) && !IN6_IS_ADDR_V4MAPPED(&v6) &&
               !IN6_IS_ADDR_MULTICAST(&v6) && inet_ntop(AF_INET6,&v6,canon,sizeof canon) && !strcmp(canon,name);
    }
    return strspn(name,"0123456789.")<size && xs_labels((const uint8_t *)name,size);
}
static int valid_pool(uint32_t ip, unsigned plen) {
    if (plen<8 || plen>29 || (ip & (UINT32_MAX >> plen))) return 0;
    return (ip>>24)==10 || (plen>=12 && (ip>>20)==0xac1) || (plen>=16 && (ip>>16)==0xc0a8);
}
/* ISO 3166-1 alpha-2, тот же набор, что в xlink/country.go. */
int xp_country(const char *code) {
    const char *codes =
        "AUATAZAXALDZASAIAOADAQAGARAMAWAFBSBDBBBHBYBZBEBJBMBGBOBQBABWBRIOBNBFBI"
        "BTVUVAGBHUVEVGVIUMTLVNGAHTGYGMGHGPGTGNGWDEGGGIHNHKGDGLGRGEGUDKJEDJDMDO"
        "EGZMEHZWILINIDJOIQIRIEISESITYECVKZKYKHCMCAQAKECYKGKICNKPCCCOKMCGCDCRCI"
        "CUKWCWLALVLSLRLBLYLTLILUMUMRMGYTMOMKMWMYMLMVMTMAMQMHMXMZMDMCMNMSMMNANR"
        "NPNENGNLNINUNZNCNOBVIMNFCXSHTCHMAEOMCKPNPKPWPSPAPGPYPEPLPTPRKRRERURWRO"
        "SVWSSMSTSASZMPSCBLMFPMSNVCKNLCRSSGSXSYSKSIUSSBSOSDSRSLTJTHTWTZTGTKTOTT"
        "TVTNTMTRUGUZUAWFUYFOFMFJPHFIFKFRGFPFTFHRCFTDMECZCLCHSESJLKECGQEREEETGS"
        "ZASSJMJP";
    for (const char *p=codes; *p; p+=2)
        if (!memcmp(code,p,2)) return 1;
    return 0;
}

/* Число символов ограничено независимо от числа байтов UTF-8. */
static int display_ok(const uint8_t *s, size_t n) {
    unsigned count=0;
    while (n) {
        unsigned c=*s++;
        n--;
        if (++count>48 || c<32 || c==127) return 0;
        if (c<128) continue;
        if (c<194 || c>244) return 0;
        unsigned rest=c<224 ? 1 : c<240 ? 2 : 3;
        if (n<rest || (c==194 && *s<160) || (c==224 && *s<160) ||
            (c==237 && *s>=160) || (c==240 && *s<144) || (c==244 && *s>=144)) return 0;
        n-=rest;
        while (rest--) if ((*s++ & 192)!=128) return 0;
    }
    return 1;
}

int xp_verify(struct xp_list *out, const uint8_t *b, size_t n, const struct xs_trust *t, uint64_t now) {
    static const uint8_t zero[32];
    if (n < 132 || n > XP_MAX || (memcmp(b,"XSN2",4) && memcmp(b,"XSN3",4) && memcmp(b,"XSN4",4) && memcmp(b,"XSN5",4)) ||
        !memcmp(t->root,zero,32) || sc_ed25519_verify(t->root,b,n-64,b+n-64)) return -1;
    if (xs_revoked(t,t->root,now)) return -1;
    const uint8_t *p=b+20, *end=b+n-64, *zone=NULL;
    unsigned dn=0;
    memset(out,0,sizeof(*out));
    if (b[3]>='4') {
        memcpy(out->ca_hash,p,32);
        out->pool=get32(p+32);
        out->plen=p[36];
        out->sni_n=p[37];
        if (!out->sni_n || out->sni_n>16 || !valid_pool(out->pool,out->plen) || !memcmp(out->ca_hash,zero,32)) return -1;
        p+=38;
        for (unsigned i=0;i<out->sni_n;i++) {
            if (end-p<2 || !*p || *p>127 || end-p<=1+*p) return -1;
            unsigned size=*p++;
            char *name=out->sni[i];
            memcpy(name,p,size);
            name[size]=0;
            if (strlen(name)!=size || !valid_sni(name,size)) return -1;
            for (unsigned j=0;j<i;j++) if (!strcmp(out->sni[j],name)) return -1;
            if (!strchr(name,'.') || strchr(name,':') || strspn(name,"0123456789.")==size) {
                if (b[3]=='5') return -1;
                out->legacy_sni |= 1u<<i;
            } else if (!*out->first_sni) strcpy(out->first_sni,name);
            p+=size;
        }
        /* Старый XSN4 мог содержать только IP. Рабочее имя тогда
         * воспроизводится из корня без обращения к DNS (WorkingNames). */
        if (!*out->first_sni) {
            uint8_t h[32];
            if (sc_hash(SC_SHA256,t->root,32,h)) return -1;
            snprintf(out->first_sni,sizeof out->first_sni,"edge-%02x%02x%02x%02x%02x%02x.net",
                     h[0],h[1],h[2],h[3],h[4],h[5]);
        }
        if (b[3]=='5') {
            if (end-p<41 || !(out->serial=get64(p)) || !memcmp(p+8,zero,32)) return -1;
            memcpy(out->main_key,p+8,32);
            p+=40;
        }
    }
    if (b[3]!='2') {
        dn=*p++;
        if (dn>247 || (size_t)(end-p)<=dn || !xs_labels(p,dn)) return -1;
        zone=p;
        memcpy(out->zone,p,dn);
        p+=dn;
    }
    out->count=0;
    out->start=get64(b+4);
    out->end=get64(b+12);
    if (now<out->start || now>=out->end) return -1;
    unsigned count=0;
    while (p<end) {
        if (count==XP_NODES || end-p<48) return -1;
        struct xp_node v = { .port=(uint16_t)((p[36]<<8)|p[37]), .modes=p[38], .load=p[39],
                             .rate=get32(p+40), .rtt=get32(p+44) };
        memcpy(&v.addr,p+32,4);
        memcpy(v.key,p,32);
        if (!memcmp(p,zero,32) || !v.port || !v.addr.s_addr || (p[32]>>4)==14 ||
            v.load>100 || !v.modes || v.modes>3) return -1;
        p+=48;
        if (zone) {
            if (end-p<25) return -1;
            unsigned len=*p++;
            if (len>63 || len+dn+5>253 || (size_t)(end-p)<len+24 ||
                !xs_labels(p,len) || memchr(p,'.',len)) return -1;
            memcpy(v.name,p,len);
            v.name[len]='.';
            memcpy(v.name+len+1,zone,dn);
            memcpy(v.name+len+1+dn,".xst",5);
            p+=len;
            memcpy(v.ip4,p,4);
            memcpy(v.ip6,p+4,16);
            memcpy(v.tunnel,p+20,4);
            p+=24;
            if (out->serial) {
                if (end-p<3 || end-p<3+*p || !display_ok(p+1,*p)) return -1;
                memcpy(v.display,p+1,*p);
                p+=1+*p;
                memcpy(v.country,p,2);
                if ((p[0] || p[1]) && !xp_country(v.country)) return -1;
                p+=2;
            }
        }
        for (unsigned i=0; i<count; i++) {
            const struct xp_node *prev=out->node+i;
            if ((v.addr.s_addr==prev->addr.s_addr && v.port==prev->port) ||
                (zone && (!strcmp(v.name,prev->name) || !memcmp(v.key,prev->key,32)))) return -1;
        }
        out->node[count++]=v;
    }
    if (!count) return -1;
    for (unsigned i=0; i<count; i++) {
        if (!xs_revoked(t,out->node[i].key,now)) {
            if (out->count!=i) out->node[out->count]=out->node[i];
            out->count++;
        }
    }
    return 0;
}

int xp_successor(const struct xp_list *old,const struct xp_list *next) {
    return next->start>=old->start && next->serial>=old->serial &&
           (!*old->zone || !strcmp(old->zone,next->zone)) &&
           (!old->sni_n || (next->sni_n && next->pool==old->pool && next->plen==old->plen &&
                             !memcmp(next->ca_hash,old->ca_hash,32)));
}

int xp_bind(struct xs_conf *c,const struct xp_node *v) {
    if (!inet_ntop(AF_INET,&v->addr,c->peer->endpoint,sizeof c->peer->endpoint)) return -1;
    strcpy(c->trust.expected,v->name);
    memcpy(c->peer->pub,v->key,32);
    c->peer->endpoint_port=v->port;
    c->node_modes=v->modes;
    c->node_kbps=v->rate;
    return 0;
}

/* Адрес появляется только после проверки подписи корня. */
int xs_bind_node(struct xs_conf *c) {
    struct xp_list *l=malloc(sizeof(*l));
    if (!l) return -1;
    int rc=-1;
    struct xs_peer *pe=c->peer;
    if (!xp_verify(l,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL))) {
        if (l->sni_n) {
            unsigned j=0;
            for (;j<l->sni_n;j++) if (!strcmp(l->sni[j],c->sni)) break;
            uint8_t hash[32];
            if ((j==l->sni_n && strcmp(l->first_sni,c->sni)) || !c->ca_n ||
                sc_hash(SC_SHA256,c->ca_der,c->ca_n,hash) ||
                memcmp(hash,l->ca_hash,32)) { free(l); return -1; }
            if (l->legacy_sni & (1u<<j)) strcpy(c->sni,l->first_sni);
        }
        /* XSN2 описывает в том числе только соседей статического пира. */
        if (c->nodes[3]=='2' && !*c->trust.expected && pe->endpoint_port &&
            !xs_revoked(&c->trust,pe->pub,(uint64_t)time(NULL))) rc=0;
        for (unsigned i=0; i<l->count; i++) {
            const struct xp_node *v=l->node+i;
            if (memcmp(v->key,pe->pub,32) || strcmp(v->name,c->trust.expected)) continue;
            char ip[INET_ADDRSTRLEN];
            if (!inet_ntop(AF_INET,&v->addr,ip,sizeof(ip))) break;
            if (!*v->name && (strcmp(ip,pe->endpoint) || v->port!=pe->endpoint_port)) continue;
            strcpy(pe->endpoint,ip);
            pe->endpoint_port=v->port;
            c->node_modes=v->modes;
            c->node_kbps=v->rate;
            rc=0;
            break;
        }
    }
    free(l);
    return rc;
}
/* Оператор подписал адреса и права. Хаб дополняет их свежими оценками
 * межнодового плеча только для сортировки кандидатов. Индексы в исходном
 * каталоге сохраняются даже при локальном отзыве одного из ключей. */
int xp_update(struct xp_list *out, const uint8_t *b, size_t n, const struct xs_trust *t, uint64_t now) {
    if (n<6 || memcmp(b,"XSQ2",4)) return xp_verify(out,b,n,t,now);
    size_t size=((size_t)b[4]<<8)+b[5];
    b+=6;
    if (size<132 || size>n-6 || memcmp(b,"XSN2",4) || xp_verify(out,b,size,t,now) || n-6-size!=(size-84)/48*8) return -1;
    const uint8_t *rates=b+size;
    for (size_t i=0;i<(size-84)/48;i++) {
        uint32_t rate=get32(rates+i*8), rtt=get32(rates+i*8+4);
        if (!rate || !rtt) continue;
        for (unsigned j=0;j<out->count;j++) {
            struct xp_node *v=&out->node[j];
            if (memcmp(b+20+i*48,v->key,32)) continue;
            v->rate=v->rate?min32(v->rate,rate):rate;
            v->rtt=max32(v->rtt,rtt);
        }
    }
    return 0;
}

size_t xp_load(struct xp_list *out, uint8_t *b, const struct xs_conf *c) {
    if (c->nodes_n && c->nodes_n<=XP_MAX &&
        !xp_verify(out,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL))) {
        memcpy(b,c->nodes,c->nodes_n);
        return c->nodes_n;
    }
    if (!*c->service_dir) return 0;
    char path[560];
    snprintf(path,sizeof(path),"%s/nodes.xsn",c->service_dir);
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return 0;
    uint8_t extra;
    ssize_t n=read(fd,b,XP_MAX);
    int ok=n>0 && read(fd,&extra,1)==0;
    close(fd);
    return ok && !xp_verify(out,b,(size_t)n,&c->trust,(uint64_t)time(NULL)) ? (size_t)n : 0;
}
uint64_t xp_cost(struct xp_quality q,uint32_t demand) {
    uint64_t penalty=q.rate && q.rate<demand ? UINT64_C(25000)*(demand-q.rate)/demand : 0;
    return q.rtt+UINT64_C(3000)*min32(q.loss,100)+penalty;
}
int xp_better(struct xp_quality q,struct xp_quality base,uint32_t demand) {
    uint64_t a=xp_cost(q,demand), b=xp_cost(base,demand);
    return base.rtt && q.rtt && q.rate && q.loss<10 && a+15000<=b && a*5<=b*4;
}
struct xp_quality xp_worst(struct xp_quality a,struct xp_quality b) {
    return (struct xp_quality){min32(a.rate,b.rate),max32(a.rtt,b.rtt),max32(a.loss,b.loss)};
}
void xp_describe(char *buf, size_t n, const struct xp_report *r, struct xp_cap remote) {
    static const char *why[] = {"Недостаточно данных об ограничении пути.", "",
        "Признаки перегрузки пути.", "Предел конечной точки. Проверьте процессор, лимит и занятость аплинка."};
    int used;
    if (r->kind == XP_SHELF)
        used=snprintf(buf,n,"Скорость упирается в ~%.1f Мбит/с, обе стороны могут ~%.1f. Похоже на ограничение пути (%u%%).",
            r->shelf/1000.,min32(xp_available(r->cap),xp_available(remote))/1000.,r->confidence);
    else used=snprintf(buf,n,"%s",why[r->kind]);
    if (used<0 || (size_t)used>=n) return;
    if (r->last.reason)
        snprintf(buf+used,n-(size_t)used," Последняя смена пути — %s, %s.",
                 xp_reason(r->last.reason),r->transport==2?"QUIC":"TCP");
    else if (r->action)
        snprintf(buf+used,n-(size_t)used," %s, %s, проба %.1f Мбит/с, сейчас %.1f Мбит/с.",
            r->action==1?"Смена прямого пути":r->action==2?"Через входную ноду":"Возврат на основной путь",
            r->transport==2?"QUIC":"TCP",r->result/1000.,r->rate/1000.);
}

/* Сначала собираем все части подряд, подпись проверяем только на целом
 * каталоге. При пропуске части ждём новое начало. */
const uint8_t *xp_fragment(struct xp_assembly *a, const uint8_t *p, size_t *len) {
    size_t n=*len, total, off;
    if (n>=12 && !memcmp(p,"XSF5",4)) {
        total=get32(p+4);
        off=get32(p+8);
        if (total<=65535) goto bad;
        p+=12;
        n-=12;
    } else if (n>=8 && !memcmp(p,"XSF3",4)) {
        total=(size_t)p[4]*256+p[5];
        off=(size_t)p[6]*256+p[7];
        p+=8;
        n-=8;
    } else {
        a->total=a->used=0;
        return p;
    }
    if (!off) { a->total=total; a->used=0; }
    if (total<=8000 || total>sizeof a->data || total!=a->total || off!=a->used ||
        off>=total || n!=(total-off>8000 ? 8000 : total-off)) goto bad;
    memcpy(a->data+off,p,n);
    a->used+=n;
    if (a->used<total) return NULL;
    *len=total;
    a->used=a->total=0;
    return a->data;
bad:
    a->used=a->total=0;
    return NULL;
}

/* Только успешные аутентифицированные пробы этого профиля. Подсказка
 * каталога о плече хаб-хаб не является RTT от устройства. */
static pthread_mutex_t probe_lock=PTHREAD_MUTEX_INITIALIZER;
static struct probe_result {
    uint8_t root[32], key[32];
    uint64_t at;
    unsigned transport;
    uint32_t rtt;
    char ip[64];
    int port;
} probes[XP_NODES];

void xp_note_probe(const struct xs_conf *c,unsigned transport,uint32_t rtt) {
    if (!rtt) return;
    pthread_mutex_lock(&probe_lock);
    struct probe_result *slot=probes;
    for (unsigned i=0;i<XP_NODES;i++) {
        struct probe_result *v=probes+i;
        if (!memcmp(v->root,c->trust.root,32) && !memcmp(v->key,c->peer->pub,32)) { slot=v; break; }
        if (v->at<slot->at) slot=v;
    }
    memcpy(slot->root,c->trust.root,32);
    memcpy(slot->key,c->peer->pub,32);
    slot->at=xp_us();
    slot->transport=transport;
    slot->rtt=rtt;
    slot->port=c->peer->endpoint_port;
    strcpy(slot->ip,c->peer->endpoint);
    pthread_mutex_unlock(&probe_lock);
}
static uint32_t initial_rtt(const struct xs_conf *c,const struct xp_node *v,unsigned modes) {
    char ip[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET,&v->addr,ip,sizeof ip)) return 0;
    uint32_t rtt=0;
    pthread_mutex_lock(&probe_lock);
    for (unsigned i=0;i<XP_NODES;i++) {
        const struct probe_result *p=probes+i;
        if (p->rtt && (p->transport&modes) && !memcmp(v->key,p->key,32) && !memcmp(c->trust.root,p->root,32) &&
            p->port==v->port && !strcmp(p->ip,ip) && xp_us()-p->at<=900000000) { rtt=p->rtt; break; }
    }
    pthread_mutex_unlock(&probe_lock);
    return rtt;
}

/* Нода держит устройство одним набором соединений: второй выход того же профиля на ТОЙ ЖЕ
 * ноде занимает те же места и выбивает первый. Ноды, занятые соседними выходами устройства,
 * автоматический выбор обходит; если свободных нет — берёт любую, как раньше. */
int (*xp_busy)(const uint8_t key[32]);
static int busy_node(const struct xp_node *v) { return xp_busy && xp_busy(v->key); }

int xp_has_free(const struct xs_conf *c) {
    struct xp_list *l=malloc(sizeof *l);
    unsigned modes=!strcmp(c->transport,"tcp") ? 1 : !strcmp(c->transport,"quic") ? 2 : 3;
    int rc=0;
    if (l && *c->trust.expected && !xp_verify(l,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL)))
        for (unsigned i=0;i<l->count && !rc;i++) {
            const struct xp_node *v=l->node+i;
            rc=(v->modes&modes) && *v->name && v->load<100 && memcmp(v->key,c->peer->pub,32) &&
               (!*c->country || !strcmp(c->country,v->country)) && !busy_node(v);
        }
    free(l);
    return rc;
}

int xp_choose(struct xs_conf *c,const struct xp_list *l,const char *choice,int measured) {
    const struct xp_node *best=NULL;
    int automatic=!strcmp(choice,"auto"), country=strlen(choice)==2 && xp_country(choice);
    uint32_t fastest=0;
    unsigned modes=!strcmp(c->transport,"tcp") ? 1 : !strcmp(c->transport,"quic") ? 2 : 3;
    for (int pass=0;pass<2 && !best;pass++)
    for (unsigned i=0;i<l->count;i++) {
        const struct xp_node *v=l->node+i;
        if (!(v->modes&modes) || !*v->name) continue;
        if (!strcmp(v->name,choice)) { best=v; break; }
        if (!automatic && (!country || strcmp(v->country,choice))) continue;
        if (!pass && busy_node(v)) continue;
        uint32_t rtt=measured ? initial_rtt(c,v,v->modes&modes) : 0;
        if (!best || (rtt && (!fastest || rtt<fastest)) ||
            (!fastest && !memcmp(c->peer->pub,v->key,32))) { best=v; fastest=rtt; }
    }
    if (!best || xp_bind(c,best)) return -1;
    c->pinned=!automatic && !country;
    strcpy(c->country,country ? choice : "");
    return 0;
}
int xp_select_node(struct xs_conf *c,const char *choice,int measured) {
    struct xp_list *l=malloc(sizeof *l);
    int rc=-1;
    if (l && *c->trust.expected && !xp_verify(l,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL)))
        rc=xp_choose(c,l,choice,measured);
    free(l);
    return rc;
}

const char *xp_reason(unsigned reason) {
    return xsipc_reason(reason);
}
int xp_same_route(const struct xp_route *a,const struct xp_route *b) {
    return a->entry==b->entry && a->port==b->port && a->transport==b->transport &&
           a->exit==b->exit && a->exit_port==b->exit_port;
}

static void put32(uint8_t *p,uint32_t x) {
    x=htonl(x);
    memcpy(p,&x,4);
}
static void put64(uint8_t *p,uint64_t x) {
    put32(p,(uint32_t)(x>>32));
    put32(p+4,(uint32_t)x);
}
static void put_route(uint8_t *p,const struct xp_route *v) {
    put32(p,v->entry);
    p[4]=(uint8_t)(v->port>>8);
    p[5]=(uint8_t)v->port;
    put32(p+6,v->exit);
    p[10]=(uint8_t)(v->exit_port>>8);
    p[11]=(uint8_t)v->exit_port;
    p[12]=v->transport;
    put32(p+13,v->q.rate);
    put32(p+17,v->q.rtt);
    put32(p+21,v->q.loss);
}
static int read_route(struct xp_route *v,const uint8_t *p) {
    v->entry=get32(p);
    v->port=(uint16_t)(p[4]*256+p[5]);
    v->exit=get32(p+6);
    v->exit_port=(uint16_t)(p[10]*256+p[11]);
    v->transport=p[12];
    v->q=(struct xp_quality){get32(p+13),get32(p+17),get32(p+21)};
    return !v->entry || !v->exit || IN_MULTICAST(v->entry) || IN_MULTICAST(v->exit) ||
           !v->port || !v->exit_port || !v->transport || v->transport>2 || v->q.loss>1000;
}

/* Классы, Serial и заявка остаются в прежнем порядке. Длины старой
 * части и тела с событием не пересекаются даже при отсутствии Serial. */
size_t xp_report_body(uint8_t *b,const struct xp_report *r,const struct xs_channel *ch,
                      const uint8_t *classes,uint64_t serial) {
    xp_encode(b,r);
    size_t n=XP_SIZE;
    if (ch->classes) { memcpy(b+n,classes,XP_CLASSES_SIZE); n+=XP_CLASSES_SIZE; }
    if (serial) { put64(b+n,serial); n+=8; }
    const struct xp_switch *e=&r->last;
    if (ch->mode==XS_PATH && ch->switches && e->reason) {
        uint8_t *p=b+n;
        memcpy(p,"XSW1",4);
        put64(p+4,e->unix_ms);
        p[12]=e->conn;
        p[13]=e->reason;
        put_route(p+14,&e->from);
        put_route(p+39,&e->to);
        n+=XP_SWITCH_SIZE;
    }
    if (ch->receive) { put32(b+n,ch->receive_kbps); n+=4; }
    return n;
}
int xp_read_report(struct xp_report *r,const uint8_t *b,size_t n,const struct xs_channel *ch,unsigned conn) {
    size_t base=XP_SIZE+(ch->classes ? XP_CLASSES_SIZE : 0);
    if (n<base || xp_decode(r,b,XP_SIZE)) return -1;
    if (ch->receive) {
        if (n<base+4 || get32(b+n-4)>10000000) return -1;
        n-=4;
    }
    if (n==base || n==base+8) return 0;
    if (!ch->switches || ch->mode!=XS_PATH ||
        (n!=base+XP_SWITCH_SIZE && n!=base+8+XP_SWITCH_SIZE)) return -1;
    const uint8_t *p=b+n-XP_SWITCH_SIZE;
    struct xp_switch *e=&r->last;
    e->unix_ms=get64(p+4);
    e->conn=p[12];
    e->reason=p[13];
    if (memcmp(p,"XSW1",4) || !e->unix_ms || e->unix_ms>INT64_MAX ||
        e->conn!=conn || conn>=XS_CONNS_MAX || !*xp_reason(e->reason) ||
        read_route(&e->from,p+14) || read_route(&e->to,p+39) || xp_same_route(&e->from,&e->to) ||
        e->to.entry!=r->ip || e->to.port!=r->port || e->to.transport!=r->transport) return -1;
    return 0;
}

void xp_remember(struct xp_history *h,const struct xp_switch *e) {
    if (!e->reason) return;
    for (unsigned i=0;i<h->count;i++) {
        const struct xp_switch *v=h->events+i;
        if (e->unix_ms==v->unix_ms && e->conn==v->conn && xp_same_route(&e->from,&v->from) &&
            xp_same_route(&e->to,&v->to)) return;
    }
    h->events[h->next]=*e;
    h->next=(h->next+1)%XP_HISTORY;
    if (h->count<XP_HISTORY) h->count++;
}
void xp_route_json(FILE *f,const struct xp_route *v) {
    if (!v->transport) { fputs("null",f); return; }
    uint32_t a=v->entry,b=v->exit;
    fprintf(f,"{\"entry\":\"%u.%u.%u.%u:%u\",\"exit\":\"%u.%u.%u.%u:%u\","
              "\"transport\":\"%s\",\"rate_kbps\":%u,\"rtt_us\":%u,\"loss_permille\":%u}",
            a>>24,(a>>16)&255,(a>>8)&255,a&255,v->port,
            b>>24,(b>>16)&255,(b>>8)&255,b&255,v->exit_port,
            v->transport==2 ? "quic" : "tcp",v->q.rate,v->q.rtt,v->q.loss);
}
void xp_switch_json(FILE *f,const struct xp_switch *e) {
    if (!e->reason) { fputs("null",f); return; }
    fprintf(f,"{\"unix_ms\":%llu,\"connection\":%u,\"reason\":\"%s\",\"from\":",
            (unsigned long long)e->unix_ms,e->conn,xp_reason(e->reason));
    xp_route_json(f,&e->from);
    fputs(",\"to\":",f);
    xp_route_json(f,&e->to);
    fputc('}',f);
}
void xp_history_json(FILE *f,const struct xp_history *h,unsigned limit) {
    unsigned n=min32(h->count,limit);
    fputs("\"switches\":[",f);
    for (unsigned i=0;i<n;i++) {
        if (i) fputc(',',f);
        xp_switch_json(f,&h->events[(h->next+XP_HISTORY-n+i)%XP_HISTORY]);
    }
    fputc(']',f);
}

/* Результат каждого обмена должен пройти пороги самостоятельно.
 * Сочетание худших компонент может не пройти их даже после двух удач. */
int xp_pick(unsigned count,xp_try probe,void *arg,struct xp_quality current,
            uint32_t demand,struct xp_quality *best) {
    int selected=-1;
    for (unsigned i=0;i<count && i<3;i++) {
        struct xp_quality a,b;
        if (probe(arg,i,&a) || !xp_better(a,current,demand) ||
            probe(arg,i,&b) || !xp_better(b,current,demand)) continue;
        struct xp_quality q=xp_worst(a,b);
        if (!xp_better(q,current,demand)) continue;
        if (selected<0 || xp_cost(q,demand)<xp_cost(*best,demand)) {
            selected=(int)i;
            *best=q;
        }
    }
    return selected;
}
