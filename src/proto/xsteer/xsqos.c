/* Сверяется с internal/qos в Go. Содержимое пакетов в таблицу потоков не пишем.
 * Память выделяем по мере появления потоков, пакетов и пропусков. */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "xsqos.h"
#include "xswire.h"

struct direction {
    long long at;
    uint64_t bytes, packets, large;
    uint32_t ssrc;
    uint16_t seq, window;
    uint8_t growth, rhythm, small, media, candidate, normal_tcp;
};
struct flow {
    struct flow *next;
    uint32_t key[4], id, seq;
    struct direction side[2];
    long long first,last,budget,fast_until,busy_until;
    uint64_t packets,bytes;
    int bulk,kind;
};
enum { ORDER_WINDOW=4096 };
struct pending {
    struct pending *next;
    uint32_t seq;
    long long due;
    size_t n;
    uint8_t data[];
};
struct order {
    uint32_t id,next;
    long long last;
    struct pending *head;
    uint8_t *missing;
};
struct packet {
    struct packet *next;
    int reusable, charged, transition;
    uint32_t flow;
    uint64_t at;
    size_t n;
    uint8_t data[];
};
struct fifo {
    struct packet *first,*last;
    unsigned n;
    size_t used;
    struct xq_aqm aqm;
    uint64_t blocked_until;
};
/* DG и DG_ACK передают открытый пакет владельцу ключей без участия
 * писателя потока. Зашифрованные очереди находятся в xsquic.c. */
enum { DG=XQ_ACK+1, DG_ACK, QUEUES };
static const unsigned limit[QUEUES]={1024,32,2048,1024,16,4};
struct lane {
    struct fifo fifo[QUEUES];
    struct packet *spare;
    unsigned urgent,ordinary,total,cached;
    int mode, protect, blocked, batch_tcp;
    size_t direct_max;
    unsigned drain_normal, direct_burst;
    uint64_t priority_until, ack_until, bdp, blocked_until;
};
struct xq_table {
    struct lane lane[XS_CONNS_MAX];
    struct {
        uint64_t second,peak[XQ_METRICS];
    } delay[3];
    pthread_mutex_t lock,order_lock;
    struct flow *bucket[2048];
    long long sweep, tick;
    unsigned count, buffered;
    uint32_t next_id;
    int tick_dirty;
    struct order order[1024];
    uint64_t before,recovered;
};

static unsigned be16(const uint8_t *p) { return p[0]*256u+p[1]; }
static uint32_t be32(const uint8_t *p) { return (be16(p)<<16)|be16(p+2); }
static void put(uint8_t *p,uint64_t v,int n) {
    while (n) { p[--n]=(uint8_t)v; v>>=8; }
}
struct xq_table *xq_create(void) {
    struct xq_table *t=calloc(1,sizeof *t);
    if (!t) return NULL;
    if (pthread_mutex_init(&t->lock,NULL)) { free(t); return NULL; }
    if (pthread_mutex_init(&t->order_lock,NULL)) {
        pthread_mutex_destroy(&t->lock);
        free(t);
        return NULL;
    }
    return t;
}
static void sweep(struct xq_table *t,long long now,int all) {
    for (unsigned i=0;i<2048;i++) {
        struct flow **p=&t->bucket[i];
        while (*p) {
            struct flow *f=*p;
            if (all || now-f->last>30000) { *p=f->next; free(f); t->count--; }
            else p=&f->next;
        }
    }
    t->sweep=now+5000;
}
void xq_destroy(struct xq_table *t) {
    if (!t) return;
    sweep(t,0,1);
    for (unsigned i=0;i<XS_CONNS_MAX;i++) xq_lane(t,i,0);
    for (unsigned i=0;i<1024;i++) {
        free(t->order[i].missing);
        while (t->order[i].head) {
            struct pending *p=t->order[i].head;
            t->order[i].head=p->next;
            free(p);
        }
    }
    pthread_mutex_destroy(&t->lock);
    pthread_mutex_destroy(&t->order_lock);
    free(t);
}

static int game_port(unsigned p) {
    return p==3074 || (3478<=p && p<=3481) || p==3659 || p==5349 ||
           (7000<=p && p<=8000) || (19132<=p && p<=19133) ||
           (19302<=p && p<=19309) || (27000<=p && p<=27100);
}

static int rtp(struct direction *a,const uint8_t *p,size_t n) {
    /* В TURN ChannelData разбираем только один уровень. */
    if (n>=4 && (p[0]&0xc0)==0x40 && be16(p+2)==n-4) { p+=4; n-=4; }
    if (n<8 || (p[0]&0xc0)!=0x80) return 0;
    if (p[1]>=192 && p[1]<=223) {
        unsigned len=4*(be16(p+2)+1);
        return len>=8 && len<=n;
    }
    if (n<12u+4u*(p[0]&15)) return 0;
    uint32_t ssrc=be32(p+8);
    uint16_t seq=(uint16_t)be16(p+2), delta=(uint16_t)(seq-a->seq);
    int match=a->candidate && a->ssrc==ssrc && delta>=1 && delta<=8;
    a->candidate=1;
    a->ssrc=ssrc;
    a->seq=seq;
    return match;
}

static int six(uint8_t bits) { return __builtin_popcount(bits)>=6; }

static int udp_fast(struct direction *a,const struct direction *b,long long gap,
                    const uint8_t *udp,size_t len,size_t n,unsigned x,unsigned y) {
    size_t size=be16(udp+4);
    size=size>=8 && size<=len ? size-8 : 0;
    const uint8_t *data=udp+8;
    if (gap>250) a->rhythm=a->small=a->media=a->candidate=0;
    a->rhythm=(a->rhythm<<1) | (a->packets>1 && gap>=7 && gap<=51);
    a->small=(a->small<<1) | (n<=300);
    a->media=(a->media<<1) | (size>=16 && (data[0]&0xc0)==0x40);

    /* Кандидат живёт и при занятом бюджете, и при совпадении по порту. */
    if (rtp(a,data,size) || game_port(x) || game_port(y)) return 1;
    if (size>=20 && !(data[0]&0xc0) && be32(data+4)==0x2112a442 &&
        !(data[3]&3) && be16(data+2)==size-20) return 1;
    return a->at-b->at<=250 && six(a->rhythm) && six(b->rhythm) &&
        ((six(a->small) && six(b->small)) ||
         ((x==443 || y==443) && six(a->media) && six(b->media)));
}

int xq_pure_ack(const uint8_t *ip,size_t n) {
    if (n<40 || ip[9]!=6 || ip[0]>>4!=4 || (be16(ip+6)&0x3fff)) return 0;
    unsigned off=(ip[0]&15)*4;
    return off>=20 && n>=off+20 && (ip[off+13]&0x3f)==0x10 &&
           4u*(ip[off+12]>>4)==n-off;
}

int xq_ack_batch(const uint8_t *p,size_t n) {
    if (n<3 || n>977 || p[0]!=XS_CTL_BATCH) return 0;
    unsigned count=0;
    for (size_t i=1;i<n;) {
        if (i+2>n || ++count>XS_BATCH_FRAMES_MAX) return 0;
        size_t len=be16(p+i);
        i+=2;
        if (len>n-i || !xq_pure_ack(p+i,len)) return 0;
        i+=len;
    }
    return 1;
}

static int classify(struct flow *f,const uint8_t *p,size_t n,unsigned off,
                    unsigned x,unsigned y,int reverse,long long now) {
    struct direction *a=&f->side[reverse], *b=&f->side[1-reverse];
    long long gap=now-a->at;
    a->at=now;
    a->packets++;
    a->bytes+=n;
    if (n>=1100) a->large++;
    if (p[9]==1) return f->kind=XQ_FAST;

    const uint8_t *l4=p+off;
    int tcp=p[9]==6;
    if (tcp) {
        unsigned w=be16(l4+14);
        if (a->window && w>a->window) a->growth=1;
        a->window=w;
    }
    if (now-f->budget>=250) {
        f->budget=now;
        f->packets=f->bytes=0;
    }
    f->packets++;
    f->bytes+=n;
    if (f->packets>256 || f->bytes>192000) {
        f->fast_until=0;
        f->busy_until=now+1000;
    }
    int allowed=now>=f->busy_until;
    uint64_t dt=(uint64_t)(now-f->first);
    if (!f->bulk && dt>=2500) {
        struct direction *h=a->bytes>=b->bytes ? a : b, *l=h==a ? b : a;
        if (h->bytes>=128*dt && h->bytes>4*l->bytes && 3*h->large>=2*h->packets &&
            (!tcp || l->growth || h->bytes>=512*dt)) f->bulk=1;
    }

    int urgent=0;
    if (tcp) {
        unsigned th=4*(l4[12]>>4);
        if (th>=20 && th<=n-off) {
            if (a->large+b->large>=4) f->fast_until=0;
            size_t len=n-off-th;
            urgent=!len && (l4[13]&0x17);
            if (len && len<=256 && allowed && a->large+b->large<4)
                f->fast_until=now+2000;
        }
    } else {
        urgent=allowed && n<=300;
        if (udp_fast(a,b,gap,l4,n-off,n,x,y) && allowed) f->fast_until=now+2000;
    }
    if (x==53 || y==53 || (now<f->fast_until && (!tcp || !f->bulk))) f->kind=XQ_FAST;
    else f->kind=f->bulk ? XQ_BULK : XQ_NORMAL;
    return urgent && (tcp || f->kind!=XQ_BULK) ? XQ_FAST : f->kind;
}

static uint32_t next_id(struct xq_table *t) {
    if (!++t->next_id) t->next_id++;
    return t->next_id;
}
struct xq_decision xq_decide(struct xq_table *t,const struct xs_conf *c,const uint8_t *p,size_t n,
                              long long now,int sequence) {
    struct xq_decision d={0};
    if (!t || n<28 || p[0]>>4!=4 || (be16(p+6)&0x3fff) ||
        (p[9]!=1 && p[9]!=6 && p[9]!=17)) return d;
    unsigned off=(p[0]&15)*4;
    if (off<20 || off+(p[9]==6 ? 20 : 8)>n) return d;
    unsigned x,y;
    if (p[9]==1) x=y=(p[off]==0 || p[off]==8) ? be16(p+off+4) : 0;
    else { x=be16(p+off); y=be16(p+off+2); }
    uint32_t src=be32(p+12),dst=be32(p+16);
    int reverse=src>dst || (src==dst && x>y);
    uint32_t key[4]={reverse ? dst : src,reverse ? src : dst,
                     reverse ? (y<<16)|x : (x<<16)|y,p[9]};
    /* Внутренний индекс таблицы. Маршрут по-прежнему задаёт xs_flow_hash. */
    uint32_t mix=key[0]*0x9e3779b1u + key[1]*0x85ebca77u +
                 key[2]*0xc2b2ae3du + key[3]*0x27d4eb2fu;
    unsigned h=mix>>21;
    pthread_mutex_lock(&t->lock);
    if (now>=t->sweep) sweep(t,now,0);
    struct flow *f=t->bucket[h];
    while (f && memcmp(f->key,key,sizeof key)) f=f->next;
    if (!f) {
        if (t->count>=16384 || !(f=calloc(1,sizeof *f))) {
            pthread_mutex_unlock(&t->lock);
            return d;
        }
        f->next=t->bucket[h];
        t->bucket[h]=f;
        memcpy(f->key,key,sizeof key);
        f->first=f->budget=now;
        t->count++;
    } else {
        if (now<f->last) now=f->last;
        if (now-f->last>5000 || (p[9]==6 && (p[off+13]&0x12)==2)) {
            *f=(struct flow){.next=f->next,.first=now,.budget=now};
            memcpy(f->key,key,sizeof key);
        }
    }
    if (!f->id) f->id=next_id(t);
    f->last=now;
    int kind=classify(f,p,n,off,x,y,reverse,now);
    for (unsigned i=0;c && i<c->traffic_n && p[9]!=1;i++) {
        const struct xs_traffic *r=&c->traffic[i];
        if (r->protocol==p[9] && (r->port==x || r->port==y)) { kind=f->kind=r->kind; break; }
    }
    d.kind=kind;
    struct direction *a=&f->side[reverse];
    if (p[9]==6 && kind!=XQ_FAST) {
        d.transition=kind==XQ_BULK && a->normal_tcp;
        a->normal_tcp=kind==XQ_NORMAL;
    }
    if (sequence && kind==XQ_BULK) {
        if (f->seq==UINT32_MAX) { f->id=next_id(t); f->seq=0; }
        d.seq=++f->seq;
        d.transition=0;
    }
    d.flow=f->id;
    pthread_mutex_unlock(&t->lock);
    return d;
}
int xq_observe(struct xq_table *t,const struct xs_conf *c,const uint8_t *p,size_t n,long long now) {
    return xq_decide(t,c,p,n,now,0).kind;
}

/* Обновление по времени завершения. Отчёт не обнуляет окно, в том числе
 * при одновременном опросе из приложения и отправке отчёта хабу. */
static void measure(struct xq_table *t,enum xq_metric what,uint64_t start,uint64_t end) {
    uint64_t sec=end/1000000, us=end>start ? end-start : 1;
    unsigned i=sec%3;
    if (t->delay[i].second>sec) return;
    if (t->delay[i].second!=sec) {
        memset(t->delay[i].peak,0,sizeof t->delay[i].peak);
        t->delay[i].second=sec;
    }
    if (t->delay[i].peak[what]<us) t->delay[i].peak[what]=us;
}

void xq_measure(struct xq_table *t,enum xq_metric what,uint64_t start,uint64_t end) {
    if (!t) return;
    pthread_mutex_lock(&t->lock);
    measure(t,what,start,end);
    pthread_mutex_unlock(&t->lock);
}

unsigned xq_report(struct xq_table *t,uint8_t *out,long long now) {
    unsigned count[3]={0};
    pthread_mutex_lock(&t->lock);
    for (unsigned i=0;i<2048;i++)
        for (struct flow *f=t->bucket[i];f;f=f->next)
            if (now-f->last<=10000) count[f->kind]++;
    if (out) {
        for (int i=0;i<3;i++) put(out+i*4,count[i],4);
        put(out+12,t->before,8);
        put(out+20,t->before-t->recovered,8);
        put(out+28,t->recovered,8);
        uint64_t peak=0, sec=(uint64_t)now/1000;
        for (unsigned i=0;i<3;i++) if (sec-t->delay[i].second<3)
            for (unsigned j=0;j<XQ_METRICS;j++)
                if (peak<t->delay[i].peak[j]) peak=t->delay[i].peak[j];
        put(out+36,peak,8);
    }
    pthread_mutex_unlock(&t->lock);
    return count[XQ_BULK];
}

/* Номера даёт хаб. Для TCP храним биты пропусков в скользящем окне.
 * Выделяем 512 байт только при первом пропуске, даже большой скачок
 * номера требует обработки не более одного окна. */
static void skip_to(struct order *f,uint32_t seq) {
    if (f->head->data[9]==6 && !f->missing) f->missing=calloc(1,ORDER_WINDOW/8);
    if (f->missing) {
        if (seq-f->next>=ORDER_WINDOW) memset(f->missing,255,ORDER_WINDOW/8);
        else for (uint32_t k=f->next;k<seq;k++)
            f->missing[(k%ORDER_WINDOW)/8]|=1u<<(k%8);
    }
    f->next=seq;
}

static void advance_order(struct order *f) {
    /* У старого отправителя после UINT32_MAX снова 1. Ноль обозначает
     * свободную ячейку, по проводу в кадре 07 он не передаётся. */
    if (f->missing) f->missing[(f->next%ORDER_WINDOW)/8]&=~(1u<<(f->next%8));
    if (!++f->next) {
        f->next=1;
        free(f->missing);
        f->missing=NULL;
    }
}
static void drain(struct xq_table *t,struct order *f,xq_emit emit,void *arg) {
    while (f->head && f->head->seq==f->next) {
        struct pending *p=f->head;
        f->head=p->next;
        t->buffered--;
        if (p->due==t->tick) t->tick_dirty=1;
        advance_order(f);
        emit(arg,p->data,p->n);
        free(p);
    }
}
int xq_order(struct xq_table *t,const uint8_t *p,size_t n,long long now,xq_emit emit,void *arg) {
    if (n<29 || n>2048 || p[0]!=XQ_ORDERED || p[9]>>4!=4 || !be32(p+5)) return -1;
    uint32_t id=be32(p+1), seq=be32(p+5);
    int rc=-1;
    pthread_mutex_lock(&t->order_lock);
    struct order *f=NULL;
    for (unsigned i=0;i<1024;i++) {
        struct order *v=&t->order[(id+i)%1024];
        if (!v->next && !f) f=v;
        if (v->next && v->id==id) { f=v; break; }
    }
    if (!f) { rc=-2; goto done; }
    if (!f->next) *f=(struct order){.id=id,.next=1};
    f->last=now;
    if (seq<f->next) {
        unsigned i=(seq%ORDER_WINDOW)/8, bit=1u<<(seq%8);
        if (p[18]!=6 || f->next-seq>ORDER_WINDOW || !f->missing || !(f->missing[i]&bit)) goto done;
        f->missing[i]&=~bit;
        emit(arg,p+9,n-9);
    } else if (seq==f->next) {
        emit(arg,p+9,n-9);
        advance_order(f);
        drain(t,f,emit,arg);
    } else {
        if (t->buffered==ORDER_WINDOW) { rc=-2; goto done; }
        struct pending **pos=&f->head;
        while (*pos && (*pos)->seq<seq) pos=&(*pos)->next;
        if (*pos && (*pos)->seq==seq) goto done;
        struct pending *q=malloc(sizeof *q+n-9);
        if (!q) { rc=-2; goto done; }
        *q=(struct pending){.next=*pos,.seq=seq,.due=now+(p[18]==6 ? 150 : 40),.n=n-9};
        memcpy(q->data,p+9,n-9);
        *pos=q;
        t->buffered++;
        if (t->buffered==1 || t->tick>=q->due) {
            t->tick=q->due;
            t->tick_dirty=0;
        }
    }
    rc=0;
done:
    pthread_mutex_unlock(&t->order_lock);
    return rc;
}
/* Единственный активный путь может спать до истечения окна. На нескольких
 * путях пропуск может появиться в другом потоке во время poll. */
int xq_wait(struct xq_table *t,long long now,int cap) {
    pthread_mutex_lock(&t->order_lock);
    if (t->buffered && t->tick_dirty) {
        /* Пропуск с ближайшим сроком успели закрыть до таймера. */
        for (unsigned i=0;i<1024;i++)
            for (struct pending *p=t->order[i].head;p;p=p->next)
                if (t->tick_dirty || t->tick>p->due) {
                    t->tick=p->due;
                    t->tick_dirty=0;
                }
    }
    long long left=t->buffered ? t->tick-now : cap;
    pthread_mutex_unlock(&t->order_lock);
    return left<=0 ? 0 : left<cap ? (int)left : cap;
}

void xq_tick(struct xq_table *t,long long now,xq_emit emit,void *arg) {
    pthread_mutex_lock(&t->order_lock);
    if (now>=t->tick) {
        t->tick=now+1000;
        for (unsigned i=0;i<1024;i++) {
            struct order *f=t->order+i;
            if (!f->head && f->next && now-f->last>30000) {
                free(f->missing);
                *f=(struct order){0};
            }
            /* Список упорядочен по номеру, время прихода может отличаться.
             * Выпускаем всё до последнего просроченного и непрерывный хвост. */
            uint32_t last=0;
            for (struct pending *p=f->head;p;p=p->next)
                if (now>=p->due) last=p->seq;
            while (f->head && f->head->seq<=last) {
                skip_to(f,f->head->seq);
                drain(t,f,emit,arg);
            }
            for (struct pending *p=f->head;p;p=p->next)
                if (t->tick>p->due) t->tick=p->due;
        }
        t->tick_dirty=0;
    }
    pthread_mutex_unlock(&t->order_lock);
}

/* У срочной датаграммы до 1091 байта данных, ещё девять занимает
 * номер группы, индекс, число оригиналов и XOR длин. */
void xq_encode(struct xq_fec *f,const uint8_t *p,size_t n,uint32_t loss,xq_emit emit,void *arg) {
    struct xq_group *g=&f->send;
    if (n>1091 || (!loss && !f->index)) { emit(arg,p,n); return; }
    if (!f->index) *g=(struct xq_group){.id=g->id+1,.count=loss>=50 ? 2 : loss>=20 ? 3 : 4};
    uint8_t b[1100]={XQ_REPAIR};
    put(b+1,g->id,4);
    b[5]=(uint8_t)f->index;
    b[6]=g->count;
    put(b+7,n,2);
    memcpy(b+9,p,n);
    emit(arg,b,n+9);
    for (size_t i=0;i<n;i++) g->data[i]^=p[i];
    g->size^=(uint16_t)n;
    if (n>f->longest) f->longest=(unsigned)n;
    if (++f->index==g->count) {
        b[5]=g->count;
        put(b+7,g->size,2);
        memcpy(b+9,g->data,f->longest);
        emit(arg,b,9+f->longest);
        f->index=f->longest=0;
    }
}
static void account(struct xq_table *t,struct xq_group *g) {
    if (!g->count) return;
    pthread_mutex_lock(&t->lock);
    t->before+=g->count-__builtin_popcount(g->original);
    t->recovered+=__builtin_popcount(g->mask)-__builtin_popcount(g->original);
    pthread_mutex_unlock(&t->lock);
}
static void bulk_close(struct xq_table *,struct xq_bulk_rx *);
void xq_reset(struct xq_table *t,struct xq_fec *f) {
    if (f->decoder) bulk_close(t,f->decoder);
    for (int i=0;i<16;i++) account(t,&f->rx[i]);
    memset(f,0,sizeof *f);
}
int xq_decode(struct xq_table *t,struct xq_fec *f,const uint8_t *p,size_t n,long long now,xq_emit emit,void *arg) {
    if (n<10 || n>1100 || p[0]!=XQ_REPAIR) return -1;
    uint32_t id=be32(p+1);
    unsigned index=p[5],k=p[6],size=be16(p+7);
    if (k<2 || k>4 || index>k || (index<k && (size!=n-9 || p[9]>>4!=4))) return -1;
    struct xq_group *g=&f->rx[id%16];
    if (!g->count || g->id!=id) {
        if (g->count && (int32_t)(id-g->id)<0) return -1;
        account(t,g);
        *g=(struct xq_group){.id=id,.count=(uint8_t)k,.at=now};
    }
    if (g->count!=k) return -1;
    if (index==k) {
        if (g->parity) return -1;
        g->parity=1;
    } else {
        g->original|=1u<<index;
        /* Как Decoder.Receive для 08. Запоздалый оригинал исправляет
         * счётчики потерь, но второй раз в принятые байты не входит. */
        if (g->mask&(1u<<index)) return -1;
        g->mask|=1u<<index;
    }
    for (size_t i=9;i<n;i++) g->data[i-9]^=p[i];
    g->size^=(uint16_t)size;
    if (index!=k) emit(arg,p+9,n-9);
    if (g->parity && (unsigned)__builtin_popcount(g->mask)==k-1 &&
        g->size>=20 && g->size<=1091 && g->data[0]>>4==4 && be16(g->data+2)==g->size && now-g->at<=40) {
        g->mask=(1u<<k)-1;
        emit(arg,g->data,g->size);
    }
    return 0;
}

static void append_fifo(struct fifo *dst,struct fifo *src) {
    if (!src->n) return;
    if (dst->last) dst->last->next=src->first;
    else dst->first=src->first;
    dst->last=src->last;
    dst->n+=src->n;
    *src=(struct fifo){0};
}

static size_t direct_max(int mode) {
    return mode==XQ_XLD1 ? 1200 : mode==XQ_LEGACY ? 1100 : 0;
}

/* При продлении на том же пути в очередях ещё открытые IP-пакеты. */
void xq_resume(struct xq_table *t,unsigned id,int mode) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=&t->lane[id];
    if (mode<l->mode) append_fifo(l->fifo+XQ_FAST,l->fifo+DG);
    if (mode!=XQ_LEGACY) append_fifo(l->fifo+XQ_ACK,l->fifo+DG_ACK);
    l->mode=mode;
    l->direct_max=direct_max(mode);
    l->protect=l->blocked=0;
    l->bdp=l->ack_until=0;
    pthread_mutex_unlock(&t->lock);
}

/* Смена пути и выбор очереди под одной блокировкой. Пакеты старого
 * сеанса никогда не уходят после смены выхода или профиля. */
unsigned xq_lane(struct xq_table *t,unsigned id,int mode) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    unsigned dropped=l->total;
    for (int i=0;i<QUEUES;i++) {
        struct packet *p=l->fifo[i].first;
        while (p) {
            struct packet *next=p->next;
            free(p);
            p=next;
        }
    }
    while (l->spare) {
        struct packet *v=l->spare;
        l->spare=v->next;
        free(v);
    }
    *l=(struct lane){.mode=mode,.direct_max=direct_max(mode)};
    pthread_mutex_unlock(&t->lock);
    return dropped;
}

size_t xq_budget(uint64_t bdp) {
    const unsigned floor=512*1209, ceiling=4u<<20;
    return bdp<floor/2 ? floor : bdp>ceiling/2 ? ceiling : (size_t)bdp*2;
}

void xq_update(struct xq_table *t,unsigned id,uint64_t bdp,int protect,int blocked,size_t max_datagram) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    l->bdp=bdp;
    l->protect=protect;
    /* Если PMTU уменьшился после чтения TUN, перенести ещё открытые
     * Fast в поток до запечатывания. До 1100 байт входит и обёртка 08. */
    size_t max=direct_max(l->mode);
    if (blocked || max_datagram<1132) max=0;
    else if (max+32>max_datagram) max=max_datagram-32;
    if (max<l->direct_max) {
        for (struct packet *v=l->fifo[DG].first;v;v=v->next)
            if (v->n>max) { append_fifo(l->fifo+XQ_FAST,l->fifo+DG); break; }
        if (!max) append_fifo(l->fifo+XQ_ACK,l->fifo+DG_ACK);
    }
    l->direct_max=max;
    l->blocked=blocked;
    pthread_mutex_unlock(&t->lock);
}

size_t xq_used(struct xq_table *t,unsigned id,int kind) {
    pthread_mutex_lock(&t->lock);
    size_t n=t->lane[id].fifo[kind].used;
    pthread_mutex_unlock(&t->lock);
    return n;
}
static unsigned slots(const struct lane *l,int k) {
    return l->mode>=XQ_LEGACY && (k==XQ_NORMAL || k==XQ_BULK) ? 4096 : limit[k];
}

/* Как internal/qos.Paths. Первый прямой QUIC резервируем на 2 с.
 * Номера для чередования пакетов bulk выдаёт только хаб. */
int xq_admit(struct xq_table *t,struct xq_decision d,uint32_t hash,const uint8_t *p,size_t n,
             uint64_t us,uint64_t now,uint64_t *deadline,int *wake) {
    int kind=d.kind;
    if (!n || n>2039 || (unsigned)kind>2) return -1;
    unsigned ids[XS_CONNS_MAX], count=0;
    int rc=-1;
    pthread_mutex_lock(&t->lock);
    for (unsigned i=0;i<XS_CONNS_MAX;i++) if (t->lane[i].mode) {
        ids[count]=i;
        if (count && t->lane[i].mode>=XQ_LEGACY && t->lane[ids[0]].mode<XQ_LEGACY) {
            ids[count]=ids[0];
            ids[0]=i;
        }
        count++;
    }
    if (!count) goto done;
    struct lane *first=&t->lane[ids[0]];
    unsigned id=ids[0];
    if (kind==XQ_FAST) first->priority_until=us+2000000;
    else {
        unsigned skip=count>1 && (first->priority_until>us || (kind==XQ_BULK && count>2));
        id=ids[skip+hash%(count-skip)];
    }
    struct lane *l=t->lane+id;
    int k=kind;
    if (kind==XQ_FAST) {
        int direct=n<=l->direct_max;
        if (xq_pure_ack(p,n)) {
            k=XQ_ACK;
            if (direct && l->mode==XQ_LEGACY && us>=l->ack_until) {
                if (l->fifo[DG_ACK].n>=4) l->ack_until=us+50000;
                else k=DG_ACK;
            }
        } else if (direct) k=DG;
    }
    struct fifo *f=l->fifo+k;
    int tcp=n>=20 && p[9]==6 && p[0]>>4==4;
    int charge=kind!=XQ_FAST && l->mode>=XQ_LEGACY &&
               !(tcp && l->mode==XQ_XLD1 && (l->blocked || !l->protect));
    size_t size=n+(d.seq ? 9 : 0);
    int bytes=charge && f->used+size>xq_budget(l->bdp);
    if (bytes || f->n>=slots(l,k)) {
        if (!deadline || !tcp || kind==XQ_FAST) goto done;
        uint64_t *skip=bytes ? &f->blocked_until : &l->blocked_until;
        if (count>1 && us<*skip) goto done;
        if (!*deadline) *deadline=now+(bytes || count==1 ? 40000 : 10000);
        if (now<*deadline) rc=-2;
        else if (count>1) *skip=now+10000;
        goto done;
    }
    struct packet *v=l->spare;
    int reusable=v || l->total<32;
    if (v) {
        l->spare=v->next;
        l->cached--;
    } else {
        v=malloc(sizeof *v+(reusable ? 2048 : size));
        if (!v) goto done;
    }
    *v=(struct packet){.at=us,.n=size,.reusable=reusable,.charged=charge,
                       .transition=d.transition,.flow=charge && l->mode==XQ_XLD1 ? d.flow : 0};
    if (charge) f->used+=size;
    if (d.seq) {
        v->data[0]=XQ_ORDERED;
        put(v->data+1,d.flow,4);
        put(v->data+5,d.seq,4);
    }
    memcpy(v->data+size-n,p,n);
    if (f->last) f->last->next=v;
    else f->first=v;
    f->last=v;
    f->n++;
    *wake=!l->total || (kind==XQ_FAST && f->n==1);
    l->total++;
    rc=(int)id;
done:
    pthread_mutex_unlock(&t->lock);
    return rc;
}
int xq_push(struct xq_table *t,int kind,uint32_t hash,const uint8_t *p,size_t n,uint64_t us,int *wake) {
    return xq_admit(t,(struct xq_decision){.kind=kind,.flow=hash},hash,p,n,us,us,NULL,wake);
}

/* До 32 IP за чтение. Оставляем место в потоковых очередях, чтобы
 * после recvmmsg не отбрасывать хвост серии TCP. */
unsigned xq_read_limit(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    unsigned n=32;
    for (unsigned i=0;i<=XQ_ACK;i++) {
        unsigned used=l->fifo[i].n;
        unsigned max=slots(l,i);
        if (used>=max) { n=0; break; }
        if (n>max-used) n=max-used;
    }
    pthread_mutex_unlock(&t->lock);
    return n;
}

int xq_full(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    struct fifo *f=l->fifo;
    int full=f[XQ_NORMAL].n>slots(l,XQ_NORMAL)-32 || f[XQ_BULK].n>slots(l,XQ_BULK)-32 ||
             f[XQ_FAST].n>=24 || f[XQ_ACK].n>=limit[XQ_ACK];
    pthread_mutex_unlock(&t->lock);
    return full;
}

int xq_ready(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    int ready=t->lane[id].total!=0;
    pthread_mutex_unlock(&t->lock);
    return ready;
}
int xq_direct(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    struct fifo *q=t->lane[id].fifo;
    int ready=q[DG].n || q[DG_ACK].n;
    pthread_mutex_unlock(&t->lock);
    return ready;
}

/* Целая часть 100000 / sqrt(k) в мкс. Вызывается только при сигнале. */
static unsigned interval(unsigned k) {
    unsigned lo=10000, hi=100000;
    while (lo<hi) {
        unsigned mid=(lo+hi+1)/2;
        if ((uint64_t)mid*mid*k<=10000000000ULL) lo=mid;
        else hi=mid-1;
    }
    return lo;
}

/* У каждого класса свой отсчёт. flow передаётся только для пакетов,
 * занявших бюджет XLD1. Смена режима не меняет уже принятое решение. */
int xq_reject(struct xq_aqm *a,uint8_t *p,size_t n,uint32_t flow,uint64_t us,uint64_t wait,unsigned left) {
    if (flow && n>=20 && p[0]>>4==4 && p[9]==6 && !(p[1]&3)) {
        if (a->flow && a->flow!=flow && us-a->last<100000) a->competing_until=us+100000;
        a->flow=flow;
        a->last=us;
        if (left>=64 && us<a->competing_until && wait>25000 && us>=a->signal_after) {
            a->signal_after=us+100000;
            return 1;
        }
    }
    if (wait<8000 || left<4) {
        a->next=a->count=0;
        return 0;
    }
    if (!a->next) a->next=us+100000;
    if (us<a->next) return 0;
    if (a->count<100) a->count++;
    a->next=us+interval(a->count);
    int ordered=n>=9 && p[0]==XQ_ORDERED;
    if (ordered) { p+=9; n-=9; }
    if (n<20 || p[0]>>4!=4) return 0;
    unsigned ihl=(p[0]&15)*4;
    if (ihl<20 || ihl>n || !(p[1]&3)) return !ordered && p[9]==17;
    p[1]|=3;
    p[10]=p[11]=0;
    unsigned sum=0;
    for (unsigned i=0;i<ihl;i+=2) sum+=be16(p+i);
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    put(p+10,~sum,2);
    return 0;
}

/* Поток и DATAGRAM обслуживаются независимо. Возвращаем буфер в кэш
 * под замком, а незакэшированный освобождаем уже после разблокировки. */
static int take(struct xq_table *t,struct lane *l,int k,uint8_t *p,size_t cap,uint64_t us,uint64_t *at,int first) {
    struct fifo *q=&l->fifo[k];
    struct packet *v=q->first;
    q->first=v->next;
    if (!--q->n) q->last=NULL;
    l->total--;
    uint64_t wait=us>v->at ? us-v->at : 0;
    if (at) *at=v->at;
    int drop=v->n>cap;
    if (v->charged) q->used-=v->n;
    /* Queue.Run проверяет время и AQM у первого пакета. StreamRecord
     * лишь добирает готовое продолжение той же записи. */
    if (first) {
        if (k<DG) measure(t,XQ_WAIT,v->at,us);
        if (k==XQ_BULK || v->charged)
            drop|=xq_reject(&q->aqm,v->data,v->n,v->flow,us,wait,q->n);
        if (v->charged && wait>100000 && v->data[0]!=XQ_ORDERED &&
            !(v->n>=20 && v->data[0]>>4==4 && v->data[9]==6)) drop=1;
        if ((k==XQ_FAST && wait>150000) || ((k==XQ_ACK || k==DG) && wait>40000) ||
            (k==DG_ACK && wait>100000)) drop=1;
        if (drop && k>=DG) measure(t,XQ_DATAGRAM,v->at,us);
    }
    int n=drop ? -1 : (int)v->n;
    if (v->reusable && l->cached<32) {
        if (!drop) memcpy(p,v->data,v->n);
        v->next=l->spare;
        l->spare=v;
        l->cached++;
        pthread_mutex_unlock(&t->lock);
    } else {
        pthread_mutex_unlock(&t->lock);
        if (!drop) memcpy(p,v->data,v->n);
        free(v);
    }
    return n;
}

/* Одна запись 05 содержит только ACK или данные одного класса.
 * Смотрим на следующий пакет до извлечения, чтобы не забирать квоту
 * у срочного пакета, появившегося во время сборки. */
int xq_next(struct xq_table *t,unsigned id,uint8_t *p,size_t cap,int *kind,uint64_t us,
            int batch,uint64_t *at) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    struct fifo *q=l->fifo;
    int urgent=q[XQ_FAST].n ? XQ_FAST : q[XQ_ACK].n ? XQ_ACK : -1;
    int other=q[XQ_NORMAL].n && (l->ordinary<4 || !q[XQ_BULK].n) ? XQ_NORMAL :
              q[XQ_BULK].n ? XQ_BULK : -1;
    if (other==XQ_BULK && q[XQ_BULK].first->transition) {
        q[XQ_BULK].first->transition=0;
        l->drain_normal=q[XQ_NORMAL].n;
    }
    if (l->drain_normal) other=XQ_NORMAL;
    int k=urgent>=0 && (l->urgent<8 || other<0) ? urgent : other;
    struct packet *v=k<0 ? NULL : q[k].first;
    int tcp=v && v->n>=20 && v->data[0]>>4==4 && v->data[9]==6;
    if (!v || (batch>=0 && (k!=batch || k==XQ_FAST || v->data[0]==XQ_ORDERED ||
        (k==XQ_NORMAL && tcp!=l->batch_tcp) || (k==XQ_BULK && q[XQ_NORMAL].n)))) {
        pthread_mutex_unlock(&t->lock);
        return 0;
    }
    if (batch<0) l->batch_tcp=tcp;
    if (k==XQ_NORMAL && l->drain_normal) l->drain_normal--;
    if (k==XQ_FAST || k==XQ_ACK) {
        if (l->urgent<8) l->urgent++;
    } else {
        l->urgent=0;
        if (k==XQ_BULK) l->ordinary=0;
        else if (l->ordinary<4) l->ordinary++;
    }
    *kind=k;
    return take(t,l,k,p,cap,us,at,batch<0);
}

int xq_pop(struct xq_table *t,unsigned id,uint8_t *p,size_t cap,int *kind,uint64_t us) {
    int n=xq_next(t,id,p,cap,kind,us,-1,NULL);
    if (n && *kind==XQ_ACK) *kind=XQ_FAST;
    return n;
}

/* normal включает уже запечатанные, но ещё не переданные pump пакеты.
 * Порог проверяется до шифрования. На время паузы новые ACK поступают
 * сразу в поток, повторного назначения DATAGRAM не будет. */
int xq_fast(struct xq_table *t,unsigned id,uint8_t *p,size_t cap,uint64_t us,
            unsigned normal,int *ack,uint64_t *at) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    struct fifo *q=l->fifo;
    if (q[DG_ACK].n && normal>=4) {
        if (us>=l->ack_until) l->ack_until=us+50000;
        append_fifo(q+XQ_ACK,q+DG_ACK);
    }
    if (!q[DG].n && !q[DG_ACK].n) {
        pthread_mutex_unlock(&t->lock);
        return 0;
    }
    *ack=!q[DG].n || (l->direct_burst>=8 && q[DG_ACK].n);
    l->direct_burst=*ack ? 0 : l->direct_burst+1;
    return take(t,l,*ack ? DG_ACK : DG,p,cap,us,at,1);
}

uint32_t xq_rate(uint32_t *sample,uint32_t delivered,int bulk) {
    uint32_t previous=*sample;
    *sample=bulk && delivered>=256 ? delivered : 0;
    if (!previous || !*sample) return 0;
    uint32_t rate=previous>delivered ? previous : delivered;
    return rate>10000000 ? 10000000 : rate;
}

/* XLD1, 0b. Длина является частью строки GF(256), дополнение нулями
 * требуется только до самой длинной строки. */
static pthread_once_t gf_once=PTHREAD_ONCE_INIT;
static uint8_t gf[256][256], inverse[256];
static void gf_init(void) {
    for (unsigned i=1;i<256;i++) for (unsigned j=1;j<256;j++) {
        uint8_t v=0,x=i;
        for (unsigned y=j;y;y>>=1) {
            if (y&1) v^=x;
            x=(uint8_t)((x<<1)^((x&128) ? 0x1d : 0));
        }
        gf[i][j]=v;
        if (v==1) inverse[i]=j;
    }
}
static void add_row(uint8_t rows[3][XQ_ROW],unsigned idx,const uint8_t *p,size_t n) {
    const uint8_t *mul=gf[idx+1], *square=gf[mul[idx+1]];
    for (size_t i=0;i<n;i++) {
        uint8_t v=p[i];
        rows[0][i]^=v;
        rows[1][i]^=mul[v];
        rows[2][i]^=square[v];
    }
}

/* Успех относится только к оригиналу. При отказе он уйдёт по STREAM,
 * поэтому проверок для незавершённой группы быть не должно. */
int xq_bulk_send(struct xq_bulk_tx *e,const uint8_t *p,size_t n,uint32_t loss,xq_send send,void *arg) {
    if (n>1209 || (!e->index && loss<3)) return send(arg,p,n);
    if (!e->index) {
        pthread_once(&gf_once,gf_init);
        e->k=loss>=20 ? 8 : 15;
        e->id++;
    }
    uint8_t b[1218]={XQ_BULK_REPAIR};
    put(b+1,e->id,4);
    b[5]=e->index;
    b[6]=e->k;
    put(b+7,n,2);
    memcpy(b+9,p,n);
    int ok=send(arg,b,n+9);
    if (ok) {
        add_row(e->checks,e->index,b+7,n+2);
        if (n+2>e->size) e->size=(unsigned)n+2;
        if (++e->index<e->k) return 1;
        for (unsigned j=0;j<3;j++) {
            b[5]=e->k+j;
            memcpy(b+7,e->checks[j],e->size);
            send(arg,b,e->size+7);
        }
    }
    e->index=e->size=0;
    memset(e->checks,0,sizeof e->checks);
    return ok;
}

struct bulk_group {
    uint32_t id;
    unsigned original, mask, k, parity;
    uint8_t checks[3][XQ_ROW];
};
struct ahead {
    uint32_t id;
    long long due;
    size_t n;
    uint8_t data[];
};
struct xq_bulk_rx {
    uint32_t latest, group;
    struct bulk_group slot[64];
    long long due;
    /* Буфер recvmmsg переиспользуется до срабатывания таймера. */
    struct { size_t n; uint8_t data[1209]; } pending[15];
    unsigned count;
    struct ahead *early[64];
};
static void bulk_account(struct xq_table *t,const struct bulk_group *g) {
    if (!g->k) return;
    unsigned sent=g->k;
    if (!g->parity) {
        sent=0;
        for (unsigned mask=g->original;mask;mask>>=1) sent++;
    }
    pthread_mutex_lock(&t->lock);
    t->before+=sent-__builtin_popcount(g->original);
    t->recovered+=__builtin_popcount(g->mask & ~g->original);
    pthread_mutex_unlock(&t->lock);
}
static void bulk_close(struct xq_table *t,struct xq_bulk_rx *d) {
    for (unsigned i=0;i<64;i++) bulk_account(t,d->slot+i);
    for (unsigned i=0;i<d->count;i++) free(d->early[i]);
    free(d);
}
static size_t bulk_length(const uint8_t *row,size_t size) {
    size_t n=be16(row);
    if (n<20 || n+2>size) return 0;
    const uint8_t *p=row+2;
    unsigned off=p[0]==XQ_ORDERED ? 9 : 0;
    return n>=off+20 && n<=off+1200 && p[off]>>4==4 && be16(p+off+2)==n-off ? n : 0;
}
static void bulk_drain(struct xq_bulk_rx *d,xq_emit emit,void *arg) {
    if (!d->due) return;
    for (unsigned i=0;i<15;i++) if (d->pending[i].n) {
        emit(arg,d->pending[i].data,d->pending[i].n);
        d->pending[i].n=0;
    }
    d->due=0;
}
static void bulk_emit(struct xq_bulk_rx *d,unsigned i,const uint8_t *row,xq_emit emit,void *arg) {
    size_t n=be16(row);
    if (!d->due) emit(arg,row+2,n);
    else {
        d->pending[i].n=n;
        memcpy(d->pending[i].data,row+2,n);
    }
}

/* Исключение Гаусса над любыми 1..3 принятыми проверками.
 * До выдачи первого восстановленного IP проверяем весь результат. */
static int repair(struct xq_bulk_rx *d,struct bulk_group *g,unsigned missing,xq_emit emit,void *arg) {
    unsigned n=__builtin_popcount(missing), col[3], mask=missing, parity=g->parity;
    uint8_t a[3][3], *rows[3];
    for (unsigned i=0;i<n;i++,mask&=mask-1) col[i]=__builtin_ctz(mask);
    for (unsigned i=0;i<n;i++,parity&=parity-1) {
        unsigned r=__builtin_ctz(parity);
        rows[i]=g->checks[r];
        for (unsigned j=0;j<n;j++) {
            unsigned x=col[j]+1;
            a[i][j]=r==0 ? 1 : r==1 ? x : gf[x][x];
        }
    }
    for (unsigned i=0;i<n;i++) {
        if (!a[i][i]) return -1;
        if (a[i][i]!=1) {
            const uint8_t *mul=gf[inverse[a[i][i]]];
            for (unsigned j=i;j<n;j++) a[i][j]=mul[a[i][j]];
            for (unsigned j=0;j<XQ_ROW;j++) rows[i][j]=mul[rows[i][j]];
        }
        for (unsigned h=0;h<n;h++) if (i!=h && a[h][i]) {
            const uint8_t *mul=gf[a[h][i]];
            for (unsigned j=i;j<n;j++) a[h][j]^=mul[a[i][j]];
            for (unsigned j=0;j<XQ_ROW;j++) rows[h][j]^=mul[rows[i][j]];
        }
    }
    for (unsigned i=0;i<n;i++) if (!bulk_length(rows[i],XQ_ROW)) return -1;
    g->mask|=missing;
    for (unsigned i=0;i<n;i++) bulk_emit(d,col[i],rows[i],emit,arg);
    return 0;
}

static int bulk_decode(struct xq_table *t,struct xq_bulk_rx *d,const uint8_t *p,size_t n,
                       long long now,xq_emit emit,void *arg) {
    uint32_t id=be32(p+1);
    unsigned idx=p[5],k=p[6];
    struct bulk_group *g=d->slot+id%64;
    if ((int32_t)(id-d->latest)>0) d->latest=id;
    if (g->id!=id || !g->k) {
        if (g->k && (int32_t)(id-g->id)<0) return -1;
        bulk_account(t,g);
        *g=(struct bulk_group){.id=id,.k=k};
    }
    if (k!=g->k) return -1;
    if (d->group!=id || now>=d->due) bulk_drain(d,emit,arg);
    if (idx<k) {
        unsigned bit=1u<<idx;
        if (g->original&bit) return -1;
        g->original|=bit;
        if (g->mask&bit) return 0;
        add_row(g->checks,idx,p+7,n-7);
        g->mask|=bit;
        if (!d->due && (g->mask&(bit-1))!=bit-1) {
            d->group=id;
            d->due=now+35;
        }
        bulk_emit(d,idx,p+7,emit,arg);
    } else {
        unsigned j=idx-k;
        if (g->parity&(1u<<j)) return -1;
        g->parity|=1u<<j;
        for (size_t i=7;i<n;i++) g->checks[j][i-7]^=p[i];
    }
    unsigned missing=((1u<<k)-1)&~g->mask;
    if (missing && __builtin_popcount(missing)<=__builtin_popcount(g->parity) &&
        repair(d,g,missing,emit,arg)) return -1;
    if (g->parity==7 || !(g->mask&(g->mask+1))) bulk_drain(d,emit,arg);
    return 0;
}
static void advance_bulk(struct xq_table *t,struct xq_bulk_rx *d,long long now,xq_emit emit,void *arg) {
    unsigned left=0;
    for (unsigned i=0;i<d->count;i++) {
        struct ahead *a=d->early[i];
        if ((int32_t)(a->id-d->latest)>0 && now<a->due) d->early[left++]=a;
        else {
            bulk_decode(t,d,a->data,a->n,now,emit,arg);
            free(a);
        }
    }
    d->count=left;
}
int xq_bulk_receive(struct xq_table *t,struct xq_fec *f,const uint8_t *p,size_t n,
                    long long now,xq_emit emit,void *arg) {
    if (n<29 || n>1218 || p[0]!=XQ_BULK_REPAIR || (p[6]!=8 && p[6]!=15) ||
        p[5]>p[6]+2 || (p[5]<p[6] && bulk_length(p+7,n-7)!=n-9)) return -1;
    if (!f->decoder) {
        pthread_once(&gf_once,gf_init);
        f->decoder=calloc(1,sizeof *f->decoder);
        if (!f->decoder) return -1;
    }
    struct xq_bulk_rx *d=f->decoder;
    uint32_t id=be32(p+1);
    int32_t jump=(int32_t)(id-d->latest);
    if (jump>1 && jump<64 && d->count<64) {
        struct ahead *a=malloc(sizeof *a+n);
        if (!a) return -1;
        *a=(struct ahead){.id=id,.n=n,.due=now+50};
        memcpy(a->data,p,n);
        d->early[d->count++]=a;
        return 0;
    }
    int rc=bulk_decode(t,d,p,n,now,emit,arg);
    if (d->count) advance_bulk(t,d,now,emit,arg);
    return rc;
}
int xq_bulk_wait(const struct xq_fec *f,long long now,int cap) {
    const struct xq_bulk_rx *d=f->decoder;
    if (!d) return cap;
    long long due=d->due;
    if (d->count && (!due || d->early[0]->due<due)) due=d->early[0]->due;
    return !due || due-now>cap ? cap : due<=now ? 0 : (int)(due-now);
}
void xq_bulk_tick(struct xq_table *t,struct xq_fec *f,long long now,xq_emit emit,void *arg) {
    struct xq_bulk_rx *d=f->decoder;
    if (!d) return;
    if (now>=d->due) bulk_drain(d,emit,arg);
    if (d->count) advance_bulk(t,d,now,emit,arg);
}
