/* Сверяется с internal/qos в Go. Читаем только заголовки IPv4, TCP и UDP.
 * Память выделяем по мере появления потоков, пакетов и пропусков. */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "xsqos.h"
#include "xswire.h"

struct direction {
    long long at;
    uint64_t bytes, packets, large, small, rhythm;
    unsigned window, growth;
};
struct flow {
    struct flow *next;
    uint8_t key[13];
    struct direction side[2];
    long long first,last;
    int kind;
};
struct pending {
    struct pending *next;
    uint32_t seq;
    long long at;
    size_t n;
    uint8_t data[];
};
struct order {
    uint32_t id,next;
    long long last;
    struct pending *head;
    unsigned count;
};
struct packet {
    struct packet *next;
    int reusable;
    uint64_t at;
    size_t n;
    uint8_t data[];
};
struct fifo {
    struct packet *first,*last;
    unsigned n;
};
static const unsigned limit[]={128,32,512};
struct lane {
    struct fifo fifo[3];
    struct packet *spare;
    unsigned urgent,ordinary,total,cached;
    int mode;
    uint64_t priority_until;
};
struct xq_table {
    struct lane lane[XS_CONNS_MAX];
    uint64_t delay;
    pthread_mutex_t lock,order_lock;
    struct flow *bucket[2048];
    long long sweep, tick;
    unsigned count, buffered;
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
    for (unsigned i=0;i<1024;i++) while (t->order[i].head) {
        struct pending *p=t->order[i].head;
        t->order[i].head=p->next;
        free(p);
    }
    pthread_mutex_destroy(&t->lock);
    pthread_mutex_destroy(&t->order_lock);
    free(t);
}

int xq_observe(struct xq_table *t,const struct xs_conf *c,const uint8_t *p,size_t n,long long now) {
    if (!t || n<28 || p[0]>>4!=4 || (p[6]&63) || p[7] || (p[9]!=6 && p[9]!=17)) return XQ_NORMAL;
    unsigned off=(p[0]&15)*4;
    if (off<20 || off+(p[9]==6 ? 20 : 8)>n) return XQ_NORMAL;
    unsigned x=be16(p+off),y=be16(p+off+2);
    int reverse=be32(p+12)>be32(p+16) || (be32(p+12)==be32(p+16) && x>y);
    uint8_t key[13]={p[9]};
    for (int i=0;i<2;i++) {
        memcpy(key+1+4*i,p+12+4*(i^reverse),4);
        memcpy(key+9+2*i,p+off+2*(i^reverse),2);
    }
    unsigned h=0;
    for (unsigned i=0;i<sizeof key;i++) h=h*31+key[i];
    h%=2048;
    pthread_mutex_lock(&t->lock);
    if (now>=t->sweep) sweep(t,now,0);
    struct flow *f=t->bucket[h];
    while (f && memcmp(f->key,key,sizeof key)) f=f->next;
    if (!f) {
        if (t->count>=16384 || !(f=calloc(1,sizeof *f))) {
            pthread_mutex_unlock(&t->lock);
            return XQ_NORMAL;
        }
        f->next=t->bucket[h];
        t->bucket[h]=f;
        memcpy(f->key,key,sizeof key);
        f->first=now;
        t->count++;
    }
    if (now<f->last || now-f->last>5000 || (p[9]==6 && (p[off+13]&18)==2)) {
        memset(f->side,0,sizeof f->side);
        f->first=now;
        f->kind=XQ_NORMAL;
    }
    f->last=now;
    struct direction *a=&f->side[reverse], *b=&f->side[1-reverse];
    long long gap=now-a->at;
    a->at=now;
    a->packets++;
    a->bytes+=n;
    if (n>=1100) a->large++;
    if (n<=768) { a->small++; if (gap>=5 && gap<=50) a->rhythm++; }
    if (p[9]==6) {
        unsigned w=be16(p+off+14);
        if (a->window && w>a->window) a->growth=1;
        a->window=w;
    }
    uint64_t dt=(uint64_t)(now-f->first);
    if (f->kind!=XQ_BULK) {
        struct direction *big=a->bytes>=b->bytes ? a : b, *other=big==a ? b : a;
        f->kind=XQ_NORMAL;
        if (dt>=2500 && big->bytes>=dt*128 && big->bytes>other->bytes*4 &&
            big->large*3>=big->packets*2 && (p[9]==17 || other->growth || big->bytes>=dt*512))
            f->kind=XQ_BULK;
        else if (dt>=100 && now-b->at<250 && a->rhythm>=6 && b->rhythm>=6 &&
            a->rhythm*2>=a->packets && b->rhythm*2>=b->packets &&
            a->small*5>=a->packets*4 && b->small*5>=b->packets*4 && a->bytes+b->bytes<=dt*160)
            f->kind=XQ_FAST;
    }
    for (unsigned i=0;c && i<c->traffic_n;i++) {
        const struct xs_traffic *r=&c->traffic[i];
        if (r->protocol==p[9] && (r->port==x || r->port==y)) { f->kind=r->kind; break; }
    }
    int kind=f->kind;
    pthread_mutex_unlock(&t->lock);
    return kind;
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
        put(out+36,t->delay,8);
    }
    pthread_mutex_unlock(&t->lock);
    return count[XQ_BULK];
}

/* Номера даёт хаб. После 40 мс не держим весь поток за потерянным пакетом. */
static void advance_order(struct order *f) {
    /* У старого отправителя после UINT32_MAX снова 1. Ноль обозначает
     * свободную ячейку, по проводу в кадре 07 он не передаётся. */
    if (!++f->next) f->next=1;
}
static void drain(struct xq_table *t,struct order *f,xq_emit emit,void *arg) {
    while (f->head && f->head->seq==f->next) {
        struct pending *p=f->head;
        f->head=p->next;
        f->count--;
        t->buffered--;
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
    if (seq<f->next) goto done;
    if (seq==f->next) {
        emit(arg,p+9,n-9);
        advance_order(f);
        drain(t,f,emit,arg);
    } else {
        if (f->count==256 || t->buffered==2048) { rc=-2; goto done; }
        struct pending **pos=&f->head;
        while (*pos && (*pos)->seq<seq) pos=&(*pos)->next;
        if (*pos && (*pos)->seq==seq) goto done;
        struct pending *q=malloc(sizeof *q+n-9);
        if (!q) { rc=-2; goto done; }
        *q=(struct pending){.next=*pos,.seq=seq,.at=now,.n=n-9};
        memcpy(q->data,p+9,n-9);
        *pos=q;
        f->count++;
        t->buffered++;
        if (t->buffered==1 || t->tick>now+40) t->tick=now+40;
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
            if (!f->head && now-f->last>30000) f->next=0;
            /* Список упорядочен по номеру, время прихода может отличаться.
             * Выпускаем всё до последнего просроченного и непрерывный хвост. */
            uint32_t last=0;
            for (struct pending *p=f->head;p;p=p->next)
                if (now-p->at>=40) last=p->seq;
            while (f->head && f->head->seq<=last) {
                f->next=f->head->seq;
                drain(t,f,emit,arg);
            }
            for (struct pending *p=f->head;p;p=p->next)
                if (t->tick>p->at+40) t->tick=p->at+40;
        }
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
void xq_reset(struct xq_table *t,struct xq_fec *f) {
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
        if (g->original&(1u<<index)) return -1;
        g->original|=1u<<index;
        if (g->mask&(1u<<index)) return 0; /* уже доставлен из чётности */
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

/* При продлении на том же пути в очередях ещё открытые IP-пакеты. */
void xq_resume(struct xq_table *t,unsigned id,int mode) {
    pthread_mutex_lock(&t->lock);
    t->lane[id].mode=mode;
    pthread_mutex_unlock(&t->lock);
}

/* Смена пути и выбор очереди под одной блокировкой. Пакеты старого
 * сеанса никогда не уходят после смены выхода или профиля. */
unsigned xq_lane(struct xq_table *t,unsigned id,int mode) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    unsigned dropped=l->total;
    for (int i=0;i<3;i++) {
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
    *l=(struct lane){.mode=mode};
    pthread_mutex_unlock(&t->lock);
    return dropped;
}

/* Как internal/qos.Paths. Первый прямой QUIC резервируем на 2 с.
 * Номера для чередования пакетов bulk выдаёт только хаб. */
int xq_push(struct xq_table *t,int kind,uint32_t hash,const uint8_t *p,size_t n,uint64_t us,int *wake) {
    if (!n || n>2039 || (unsigned)kind>2) return -1;
    unsigned ids[XS_CONNS_MAX], count=0;
    int rc=-1;
    pthread_mutex_lock(&t->lock);
    for (unsigned i=0;i<XS_CONNS_MAX;i++) if (t->lane[i].mode) {
        ids[count]=i;
        if (count && t->lane[i].mode>t->lane[ids[0]].mode) {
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
    struct fifo *f=l->fifo+kind;
    if (f->n>=limit[kind]) goto done;
    /* До одного чтения TUN на путь. Все повторно используемые буферы
     * вмещают максимальный пакет, остальная очередь выделяется по размеру. */
    struct packet *v=l->spare;
    int reusable=v || l->total<32;
    if (v) {
        l->spare=v->next;
        l->cached--;
    } else {
        v=malloc(sizeof *v+(l->total<32 ? 2039 : n));
        if (!v) goto done;
    }
    *v=(struct packet){.at=us,.n=n,.reusable=reusable};
    memcpy(v->data,p,n);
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

/* Все прочитанные пакеты могут оказаться срочными. После recvmmsg
 * вернуть излишек источнику уже нельзя. */
unsigned xq_read_limit(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    struct fifo *f=t->lane[id].fifo;
    unsigned n=32;
    for (unsigned i=0;i<3;i++)
        if (n>limit[i]-f[i].n) n=limit[i]-f[i].n;
    pthread_mutex_unlock(&t->lock);
    return n;
}

int xq_full(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    struct fifo *f=t->lane[id].fifo;
    int full=f[XQ_NORMAL].n>96 || f[XQ_BULK].n>480 || f[XQ_FAST].n>=24;
    pthread_mutex_unlock(&t->lock);
    return full;
}

int xq_ready(struct xq_table *t,unsigned id) {
    pthread_mutex_lock(&t->lock);
    int ready=t->lane[id].total!=0;
    pthread_mutex_unlock(&t->lock);
    return ready;
}

/* Восемь срочных подряд, четыре обычных до очередного bulk. */
static int pop(struct xq_table *t,unsigned id,uint8_t *p,size_t cap,int *kind,uint64_t us,int fast) {
    pthread_mutex_lock(&t->lock);
    struct lane *l=t->lane+id;
    struct fifo *q=l->fifo;
    if (!l->total) { pthread_mutex_unlock(&t->lock); return 0; }
    int k=l->urgent<8 && q[XQ_FAST].n ? XQ_FAST :
          l->ordinary<4 && q[XQ_NORMAL].n ? XQ_NORMAL :
          q[XQ_BULK].n ? XQ_BULK : q[XQ_NORMAL].n ? XQ_NORMAL : XQ_FAST;
    struct packet *v=q[k].first;
    if (fast && (k!=XQ_FAST || v->n>1100)) {
        pthread_mutex_unlock(&t->lock);
        return 0;
    }
    q[k].first=v->next;
    if (!--q[k].n) q[k].last=NULL;
    l->total--;
    int drop=v->n>cap;
    if (k==XQ_FAST) {
        l->urgent++;
        t->delay=us-v->at;
        if (t->delay>40000) drop=1;
    } else {
        l->urgent=0;
        l->ordinary=k==XQ_BULK ? 0 : l->ordinary+1;
    }
    *kind=k;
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

int xq_pop(struct xq_table *t,unsigned id,uint8_t *p,size_t cap,int *kind,uint64_t us) {
    return pop(t,id,p,cap,kind,us,0);
}

int xq_fast(struct xq_table *t,unsigned id,uint8_t *p,size_t cap,uint64_t us) {
    int kind;
    return pop(t,id,p,cap,&kind,us,1);
}

uint32_t xq_rate(uint32_t *sample,uint32_t delivered,int bulk) {
    uint32_t previous=*sample;
    *sample=bulk && delivered>=256 ? delivered : 0;
    if (!previous || !*sample) return 0;
    uint32_t rate=previous>delivered ? previous : delivered;
    return rate>10000000 ? 10000000 : rate;
}
