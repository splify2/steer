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
        get32(b+52),get32(b+56),get32(b+60),get32(b+64),get32(b+68) };
    return r->kind > 3 || r->confidence > 100 || r->loss > 1000 || r->port > 65535 ||
           r->transport > 2 || r->action > 3 ? -1 : 0;
}
uint32_t xp_available(struct xp_cap c) {
    uint32_t up = c.limit ? c.limit : c.uplink;
    return up > c.busy ? min32(c.cpu, up - c.busy) : 0;
}
static int limited(struct xp_cap c, uint64_t hi) {
    return (c.cpu && (uint64_t)c.cpu*9 <= hi*10) ||
        (c.limit && (uint64_t)xp_available(c)*9 <= hi*10);
}
void xp_classify(struct xp_detector *d, struct xp_report *r, struct xp_cap remote) {
    if (r->rtt && (!d->base || d->base > r->rtt)) d->base = r->rtt;
    d->window[d->pos++ % 6] = (struct xp_sample){r->rate, r->rtt, r->loss};
    uint32_t lo = UINT32_MAX, hi = 0, delay = 0, lost = 0;
    for (int i = 0; i < 6; i++) {
        struct xp_sample p = d->window[i];
        lo = min32(lo,p.rate);
        hi = max32(hi,p.rate);
        delay = max32(delay,p.rtt);
        lost += p.loss > 0;
    }
    unsigned next = XP_UNKNOWN, confidence = 0;
    d->candidate = 0;
    if (lo >= 256 && d->base) {
        int flat = (uint64_t)hi*100 <= (uint64_t)lo*112;
        int calm = delay <= (uint64_t)d->base + max32(5000,d->base/5);
        if (limited(r->cap,hi) || limited(remote,hi)) {
            next = XP_ENDPOINT;
            confidence = 90;
        } else if (!calm || (!flat && lost >= 2)) {
            next = XP_CONGESTION;
            confidence = 80;
        } else if (flat) {
            d->candidate = 1;
            if (min32(xp_available(r->cap),xp_available(remote)) >= (uint64_t)hi*2 && lost >= 2) {
                next = XP_SHELF;
                confidence = lost >= 4 ? 95 : 80;
            }
        }
    }
    d->flat_windows = d->candidate ? d->flat_windows+1 : 0;
    d->candidate = d->flat_windows>=2;
    d->streak = next == XP_SHELF ? d->streak+1 : 0;
    if (next == XP_SHELF && d->streak < 2) next = XP_UNKNOWN;
    if (next) {
        d->kind = next;
        d->confidence = confidence;
        d->misses = 0;
        d->shelf = next == XP_SHELF ? lo+(hi-lo)/2 : 0;
    } else if (++d->misses >= 3) d->kind = d->confidence = d->shelf = 0;
    r->kind = d->kind;
    r->confidence = d->confidence;
    r->shelf = d->shelf;
}
void xp_measure(struct xp_meter *m, struct xp_report *r, uint64_t now, uint64_t ack,
                uint64_t received, struct xp_stats stats) {
    uint64_t ms = now - m->at;
    r->received = received;
    r->rate = r->loss = m->outgoing = 0;
    if (m->at && ms && ms <= 6000 && ack >= m->ack && received >= m->received) {
        uint64_t a = ack-m->ack, b = received-m->received;
        m->outgoing = clamp32(a*8/ms);
        r->rate = clamp32((a>b?a:b)*8/ms);
        if (stats.sent > m->prev.sent && stats.lost > m->prev.lost)
            r->loss = min32(1000,max32(1,clamp32((stats.lost-m->prev.lost)*1000/(stats.sent-m->prev.sent))));
    }
    m->at = now;
    m->ack = ack;
    m->received = received;
    m->prev = stats;
    r->rtt = stats.rtt;
    if (++m->age > 150 || r->rate > m->peak) { m->peak = r->rate; m->age = 0; }
    r->bottleneck = stats.estimate ? stats.estimate : m->peak;
}
void xp_capacity(struct xp_capacity *state,struct xp_cap *c,unsigned slot,uint32_t rate,uint64_t now) {
    static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
    static struct xp_capacity hub;
    if (!state) state=&hub;
    if (slot>=XS_PEERS_MAX*XS_CONNS_MAX) return;
    pthread_mutex_lock(&lock);
    state->path[slot].rate=rate;
    state->path[slot].at=now;
    uint64_t sum=0;
    for (unsigned i=0;i<XS_PEERS_MAX*XS_CONNS_MAX;i++)
        if (now<state->path[i].at+6000) sum+=state->path[i].rate;
    if (sum>state->peak || now>state->at+300000) {
        state->peak=clamp32(sum);
        state->at=now;
    }
    c->uplink=state->peak;
    c->busy=clamp32(sum-rate);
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
    out->sni_n=0;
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
static uint64_t score(struct xp_quality q) {
    return (uint64_t)q.rate*100000/(100000+(uint64_t)q.rtt);
}
int xp_better(struct xp_quality q, struct xp_quality base, int home, uint32_t shelf) {
    if (q.rate<256 || !q.rtt) return 0;
    if (home) return (uint64_t)q.rate*2 >= (uint64_t)shelf*3 && score(q)*10 >= score(base)*9;
    return (uint64_t)q.rate*4 >= (uint64_t)base.rate*5 && score(q)*5 >= score(base)*6;
}
void xp_describe(char *buf, size_t n, const struct xp_report *r, struct xp_cap remote) {
    static const char *why[] = {"Недостаточно данных об ограничении пути.", "",
        "Признаки перегрузки пути.", "Предел конечной точки. Проверьте процессор, лимит и занятость аплинка."};
    int used;
    if (r->kind == XP_SHELF)
        used=snprintf(buf,n,"Скорость упирается в ~%.1f Мбит/с, обе стороны могут ~%.1f. Похоже на ограничение пути (%u%%).",
            r->shelf/1000.,min32(xp_available(r->cap),xp_available(remote))/1000.,r->confidence);
    else used=snprintf(buf,n,"%s",why[r->kind]);
    if (r->action && r->kind==XP_UNKNOWN && r->shelf)
        used=snprintf(buf,n,"Прежняя полка ~%.1f Мбит/с.",r->shelf/1000.);
    if (r->action && used>=0 && (size_t)used<n)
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

/* По коду страны выбираем наименее загруженную ноду, при равенстве — меньший RTT.
 * auto снимает фильтр страны. Произвольные адреса в выбор не попадают. */
int xs_select_node(struct xs_conf *c, const char *choice) {
    struct xp_list *l=malloc(sizeof *l);
    const struct xp_node *best=NULL;
    int rc=-1;
    if (!l || !*c->trust.expected || xp_verify(l,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL)))
        goto done;
    for (unsigned i=0;i<l->count;i++) {
        const struct xp_node *v=l->node+i;
        if (!strcmp(c->transport,"tcp") && !(v->modes&1)) continue;
        if (!strcmp(c->transport,"quic") && !(v->modes&2)) continue;
        if (!strcmp(v->name,choice)) { best=v; break; }
        if (strcmp(choice,"auto") && (!*v->country || strcmp(v->country,choice))) continue;
        if (!best || v->load<best->load || (v->load==best->load && v->rtt<best->rtt)) best=v;
    }
    if (!best) goto done;
    strcpy(c->trust.expected,best->name);
    memcpy(c->peer->pub,best->key,32);
    rc=xs_bind_node(c);
done:
    free(l);
    return rc;
}
