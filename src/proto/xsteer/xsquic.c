/* Один поток QUIC на сессию. Сокет между циклами событий ограничивает
 * очередь, закрытие его клиентской стороны останавливает владельца QUIC. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdatomic.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include "xsquic.h"
#include "xsconf.h"
#include "xsrate.h"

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
/* Переживает EOF на клиентском fd, чтобы не потерять причину закрытия
 * и последние счётчики между завершением pump и чтением в xsclient. */
struct xs_quic_monitor {
    unsigned refs;
    int closed;
    xs_quic_delay delay;
    void *arg;
    struct xs_quic_loss loss;
};
/* Один производитель, один потребитель. Писатель не трогает
 * занятые слоты, пока pump передаёт их ngtcp2 без блокировки. */
struct tx_dg {
    uint64_t at;
    size_t n;
    uint8_t data[1250];
    size_t original;
    uint8_t ip[1209];
};
struct tx_ring {
    struct tx_dg *slots;
    unsigned cap,head,n;
};
/* Дополнительный предел данных поверх окна ngtcp2. Метки и RTT в нс.
 * Окно для перестановок ведём отдельно от оценок BDP и потерь. */
struct flight_guard {
    uint64_t start,last,pause,lowest,delivered,peak,limit;
    int tight;
};
struct reorder_window {
    uint64_t size,round,low;
    int congested;
};
struct bridge {
    struct xs_quic_monitor *monitor;
    struct xs_quic_loss loss;
    struct dg_queue in;
    struct xs_delivery model;
    unsigned acked,lost;
    _Atomic int tun,wide;
    _Atomic unsigned ack_run, measured;
    int brutal;
    struct flight_guard guard;
    struct reorder_window window;
    struct xs_quic_state state;
    size_t max_datagram;
    /* Обратное давление оставляет очередь в xsqos. Владелец QUIC
     * принимает только короткую пачку. У Fast отдельные 16 мест. */
    struct tx_dg normal[8],fast[16],acks[4];
    struct tx_ring out[3];
    unsigned burst,waiting;
    int app_dg;
    struct qc *q;
    struct bridge *next;
    int client;
    struct qc_stats snapshot;
    _Atomic int probe;
    uint64_t dial_until;
    int fd, dg, server, ready, dead;
    /* 64 КиБ на RTT 100 мс ограничивали поток уже около 5 Мбит/с.
     * Память и кредит ограничены вместе, в том числе при медленном TUN. */
    uint8_t rx[2*1024*1024],tx[65536];
    size_t off, n;
};

/* ngtcp2 читает только его владелец. Снаружи доступна копия. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct bridge *head;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static struct bridge *lookup(int fd) {
    struct bridge *b=head;
    while (b && b->client!=fd) b=b->next;
    return b;
}
struct xs_quic_monitor *xs_quic_track(int fd,xs_quic_delay delay,void *arg) {
    pthread_mutex_lock(&lock);
    struct bridge *b=head;
    while (b && b->client!=fd) b=b->next;
    struct xs_quic_monitor *m=b ? b->monitor : NULL;
    if (m) { m->refs++; m->delay=delay; m->arg=arg; }
    pthread_mutex_unlock(&lock);
    return m;
}
struct xs_quic_loss xs_quic_loss(struct xs_quic_monitor *m,int release) {
    if (!m) return (struct xs_quic_loss){0};
    pthread_mutex_lock(&lock);
    struct xs_quic_loss out=m->loss;
    if (release) {
        /* После возврата клиент вправе удалить общую таблицу потоков. */
        m->delay=NULL;
        m->arg=NULL;
        if (!--m->refs) free(m);
    }
    pthread_mutex_unlock(&lock);
    return out;
}
static void snapshot(struct bridge *b) {
    struct qc_stats st;
    qc_stats_get(b->q,&st);
    pthread_mutex_lock(&lock);
    b->snapshot=st;
    b->monitor->loss=b->loss;
    b->monitor->loss.kernel=qc_rxq_drops(b->q);
    b->monitor->loss.queue+=st.dg_dropped;
    pthread_mutex_unlock(&lock);
}
/* Короткая проба часто укладывается между секундными снимками.
 * Только её владелец обновляет счётчики на каждой итерации. */
void xs_quic_probe_stats(int fd) {
    pthread_mutex_lock(&lock);
    for (struct bridge *b=head;b;b=b->next) if (b->client==fd) { b->probe=1; break; }
    pthread_mutex_unlock(&lock);
}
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
static void outcome(void *arg,uint64_t ns,int lost) {
    struct bridge *b=arg;
    (void)ns;
    if (lost) b->lost++;
    else b->acked++;
}
static uint64_t larger(uint64_t a,uint64_t b) { return a>b ? a : b; }
static uint64_t smaller(uint64_t a,uint64_t b) { return a<b ? a : b; }

/* transport/latency.go. Две длинные паузы рядом означают группировку
 * ACK. В таком интервале минимум RTT не даёт оценить очередь. */
static void guard_ack(struct flight_guard *g,uint64_t at,uint64_t base,uint64_t rtt,
                      uint64_t bytes,uint64_t prior) {
    if (base<5000000 || base>1000000000 || rtt<base) { g->limit=0; return; }
    if (g->last && at-g->last>=larger(10000000,base/2)) {
        if (g->pause && at-g->pause<=2*base) {
            *g=(struct flight_guard){.tight=g->tight,.start=at,.last=at,.pause=at,.lowest=rtt};
            return;
        }
        g->pause=at;
    }
    g->last=at;
    uint64_t dt=at-g->start;
    if (!g->start || dt>larger(4*base,500000000)) {
        *g=(struct flight_guard){.tight=g->tight,.start=at,.last=at,.lowest=rtt};
        return;
    }
    g->lowest=g->limit && !g->delivered ? rtt : smaller(rtt,g->lowest);
    g->peak=larger(g->peak,prior);
    g->delivered+=bytes;
    if (dt<larger(10000000,g->limit ? base : base/2)) return;
    if (g->peak>=24000 && g->delivered>=6000) {
        uint64_t extra=g->lowest-base;
        uint64_t target=g->peak*((base+(g->tight ? 500000 : 2000000))/1000)/(g->lowest/1000);
        if (extra>(g->tight ? 1500000u : 3000000u) && g->peak>=g->limit*9/10) {
            if (!g->limit) g->limit=g->peak;
            uint64_t floor=g->tight ? g->limit*3/4 : g->limit*7/8;
            g->limit=larger(24000,larger(floor,smaller(g->limit,target)));
        } else if (g->limit && extra<(g->tight ? 1000000u : 2500000u) && g->peak>=g->limit*9/10) {
            g->limit+=g->tight ? larger(4000,g->limit/48) : larger(6000,g->limit/24);
        }
    }
    g->start=at;
    g->lowest=rtt;
    g->delivered=g->peak=0;
}

static void adjust_window(struct bridge *b,struct qc_pacing *p,uint64_t at,uint64_t rtt,uint64_t prior) {
    const struct xs_delivery *m=&b->model;
    struct reorder_window *w=&b->window;
    uint64_t base=m->base;
    if (base<5000000 || base>1000000000) return;
    int early=at<m->early_until, high=m->sample.permille>=40 || xs_high_loss(&m->sample);
    unsigned measured=b->measured;
    if (!w->size) {
        if (!early || !high || measured>100) return;
        *w=(struct reorder_window){.size=larger(96000,prior),.round=at};
        p->sent=0;
        return;
    }
    if (rtt>=base && (!w->low || rtt<w->low)) w->low=rtt;
    uint64_t dt=at-w->round;
    if (dt<base) return;
    if ((!early && !high) || dt>larger(5*base,1000000000) || measured>180) {
        w->size=0;
        return;
    }
    if (measured>100 || w->low>base+5000000) {
        w->congested=1;
        w->size=larger(24000,w->size*7/8);
    } else if (p->sent>=w->size*3/4 && w->low && w->low<base+2000000) {
        uint64_t step=w->size/(w->congested ? 24 : 6);
        w->size=smaller(8u<<20,w->size+larger(4000,step));
    }
    w->round=at;
    w->low=p->sent=0;
}

static void tune(struct bridge *b,struct qc_pacing *p,uint64_t at,uint64_t bytes,uint64_t minimum,
                 uint64_t rtt,uint64_t smooth,uint64_t prior) {
    struct xs_delivery *m=&b->model;
    struct flight_guard *g=&b->guard;
    int protected=b->wide && at<m->bulk_until;
    uint64_t base=protected && m->base ? m->base : minimum;
    if (protected && !b->brutal) adjust_window(b,p,at,rtt,prior);
    else b->window.size=0;
    if (g->tight!=protected) *g=(struct flight_guard){.tight=protected};
    unsigned run=b->ack_run;
    if (protected && (run>=16 || !p->large || at-p->large>larger(4*base,250000000))) {
        *g=(struct flight_guard){.tight=1};
        if (!b->brutal && m->base>=5000000 && m->base<=1000000000 && m->sample.permille>=3 && run>=16) {
            b->window.size=larger(b->window.size,144000);
            b->window.round=at;
        }
    } else {
        if (protected && smooth>rtt && smooth<2*base) rtt=(smooth+rtt)/2;
        if (!protected || rtt>=base) guard_ack(g,at,base,rtt,bytes,prior);
    }
    uint64_t w=b->window.size;
    p->limit=w ? w+w/3 : g->limit;
    p->rate=w ? w : g->limit;
    p->period=base;
    p->credit=w ? 1500000 : protected ? 1000000 : 2500000;
}

static void feedback(void *arg,uint64_t ns,uint64_t bytes,uint64_t minimum,
                     uint64_t latest,uint64_t smooth,uint64_t prior,struct qc_pacing *p) {
    struct bridge *b=arg;
    unsigned acked=b->acked,lost=b->lost;
    b->acked=b->lost=0;
    if ((!acked && !lost) || !b->tun) return;
    struct xs_delivery *m=&b->model;
    uint64_t old=m->bdp,until=m->bulk_until;
    uint32_t rate=m->sample.permille;
    /* В quic-go OnPacketAcked предшествует OnCongestionEventEx. */
    if (acked) {
        if (b->wide) xs_rtt_sample(m,ns,latest);
        tune(b,p,ns,bytes,minimum,latest,smooth,prior);
    }
    xs_feedback(m,b->wide,ns,acked,lost,bytes,minimum);
    if (old==m->bdp && until==m->bulk_until && rate==m->sample.permille) return;
    pthread_mutex_lock(&lock);
    b->state.bdp=m->bdp;
    b->state.bulk_until=m->bulk_until;
    b->state.permille=m->sample.permille;
    pthread_mutex_unlock(&lock);
}
void xs_quic_tun(int fd,int wide) {
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    if (b) { b->wide=wide; b->tun=1; }
    pthread_mutex_unlock(&lock);
}

/* Вызов сразу после connect: IK до завершения QUIC не знает возможностей
 * пира. На медленном пути оставляем прежний тайм-аут соединения. */
int xs_quic_offer(int fd) {
    struct timespec end;
    clock_gettime(CLOCK_REALTIME,&end);
    end.tv_sec+=4;
    pthread_mutex_lock(&lock);
    struct bridge *b;
    while ((b=lookup(fd)) && !b->ready) {
        if (pthread_cond_timedwait(&changed,&lock,&end)) { b=NULL; break; }
    }
    int ok=b ? b->max_datagram>=1132 : -1;
    pthread_mutex_unlock(&lock);
    return ok;
}
int xs_quic_datagrams(int fd) {
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    int supported=b && b->max_datagram>=1132;
    pthread_mutex_unlock(&lock);
    return supported;
}
struct xs_quic_state xs_quic_state(int fd,unsigned ack_run,unsigned measured) {
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    struct xs_quic_state st={0};
    if (b) {
        b->ack_run=ack_run;
        b->measured=measured;
        st=b->state;
        st.max=b->max_datagram;
        st.room=b->out[0].cap-b->out[0].n;
        if (st.room<4) b->waiting=1;
    }
    pthread_mutex_unlock(&lock);
    return st;
}
unsigned xs_quic_pending(int fd,uint32_t *loss) {
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    unsigned n=b ? b->out[2].n : 0;
    if (b && b->state.permille>*loss) *loss=b->state.permille;
    pthread_mutex_unlock(&lock);
    return n;
}

static struct queued_dg *copy_dg(const uint8_t *p,size_t n) {
    struct queued_dg *v=malloc(sizeof *v+n);
    if (!v) return NULL;
    *v=(struct queued_dg){.at=now_us(),.n=n};
    memcpy(v->packet,p,n);
    return v;
}
static void append_dg(struct dg_queue *q,struct queued_dg *v) {
    if (q->last) q->last->next=v;
    else q->first=v;
    q->last=v;
    q->count++;
}
static struct queued_dg *pop_dg(struct dg_queue *q) {
    struct queued_dg *v=q->first;
    q->first=v->next;
    if (!--q->count) q->last=NULL;
    return v;
}
unsigned xs_quic_send(int fd,int dg,const struct xs_quic_dg *v,unsigned count,uint64_t *bytes) {
    unsigned dropped=0;
    pthread_mutex_lock(&lock);
    struct bridge *b=head;
    while (b && (b->client!=fd || b->app_dg!=dg)) b=b->next;
    if (!b) { pthread_mutex_unlock(&lock); return count; }
    int wake=!b->out[0].n && !b->out[1].n && !b->out[2].n;
    for (unsigned i=0;i<count;i++) {
        if ((unsigned)v[i].fast>=3) { dropped++; continue; }
        struct tx_ring *q=b->out+v[i].fast;
        if (q->n==q->cap || v[i].n<=32 || v[i].n>(b->wide ? 1250u : 1132u) || v[i].n>b->max_datagram) {
            if (b->monitor->delay) b->monitor->delay(b->monitor->arg,v[i].at,now_us());
            dropped++;
            continue;
        }
        if (v[i].fast && !q->n) wake=1;
        struct tx_dg *d=&q->slots[(q->head+q->n++)%q->cap];
        d->original=0;
        d->at=v[i].at;
        d->n=v[i].n;
        memcpy(d->data,v[i].data,d->n);
        *bytes+=d->n-32;
    }
    pthread_mutex_unlock(&lock);
    if (wake && dropped<count) {
        ssize_t rc;
        do rc=send(dg,"",0,MSG_DONTWAIT|MSG_NOSIGNAL); while (rc<0 && errno==EINTR);
    }
    return dropped;
}

int xs_quic_write(int fd,int dg,const uint8_t *sealed,size_t n,uint64_t at,
                  const uint8_t *original,size_t len) {
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    if (!b || b->app_dg!=dg || b->state.failed || n>b->max_datagram ||
        n<=32 || n>(b->wide ? sizeof b->normal[0].data : 1132u) ||
        len>sizeof b->normal[0].ip || b->out[0].n==b->out[0].cap) {
        pthread_mutex_unlock(&lock);
        return 0;
    }
    struct tx_ring *q=b->out;
    int wake=!q->n;
    struct tx_dg *d=&q->slots[(q->head+q->n++)%q->cap];
    d->at=at;
    d->n=n;
    d->original=len;
    if (len) memcpy(d->ip,original,len);
    memcpy(d->data,sealed,n);
    pthread_mutex_unlock(&lock);
    if (wake) {
        ssize_t rc;
        do rc=send(dg,"",0,MSG_DONTWAIT|MSG_NOSIGNAL); while (rc<0 && errno==EINTR);
    }
    return 1;
}

static void retire(struct tx_ring *q,uint64_t *first) {
    if (*first>q->slots[q->head].at) *first=q->slots[q->head].at;
    q->head=(q->head+1)%q->cap;
    q->n--;
}

/* Если PMTU изменился между проверкой и отправкой, возвращаем писателю
 * ровно непринятый хвост. Пока он не забран, pump к нему не обращается. */
int xs_quic_fallback(int fd,uint8_t *p,uint64_t *at,uint64_t *bytes) {
    int n=0;
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    if (b && b->state.failed) {
        struct tx_ring *q=b->out;
        while (q->n && !n) {
            struct tx_dg *d=&q->slots[q->head];
            *bytes-=d->n-32;
            *at=d->at;
            n=(int)d->original;
            if (n) memcpy(p,d->ip,n);
            retire(q,at);
        }
        if (!q->n) b->state.failed=0;
    }
    pthread_mutex_unlock(&lock);
    return n;
}

/* Вся пачка завершена в один момент. Для максимума достаточно самого
 * раннего начала, блокировку общей таблицы берём один раз на пачку. */
static void dg_delay(struct bridge *b,uint64_t first,uint64_t now) {
    if (first!=UINT64_MAX && b->monitor->delay)
        b->monitor->delay(b->monitor->arg,first,now);
}

/* При исчерпании cwnd или бюджета pacing сохраняем хвост в исходных
 * слотах. Выбор срочной очереди пересчитывается после каждой пачки. */
static int send_queued(struct bridge *b,uint64_t *expiry) {
    struct iovec vec[16];
    unsigned fast[16],used[3]={0},burst=b->burst,n=0;
    uint64_t now=now_us(),first=UINT64_MAX;
    pthread_mutex_lock(&lock);
    for (int i=0;i<3;i++) {
        if (!i && (b->state.failed || b->tun)) continue;
        struct tx_ring *q=b->out+i;
        while (q->n && now>q->slots[q->head].at+(i==1 ? 40000u : 100000u)) {
            retire(q,&first);
            b->loss.queue++;
        }
        if (q->n) {
            uint64_t due=q->slots[q->head].at+(i==1 ? 40001u : 100001u);
            if (*expiry>due) *expiry=due;
        }
    }
    dg_delay(b,first,now);
    while (n<16) {
        int normal=!b->state.failed && b->out[0].n>used[0];
        int urgent=b->out[1].n>used[1], ack=b->out[2].n>used[2];
        if (!normal && !urgent && !ack) break;
        unsigned k=urgent && (burst<8 || (!normal && !ack)) ? 1 : ack ? 2 : 0;
        struct tx_ring *q=b->out+k;
        struct tx_dg *d=&q->slots[(q->head+used[k]++)%q->cap];
        vec[n]=(struct iovec){d->data,d->n};
        fast[n++]=k;
        burst=k==1 ? burst+1 : 0;
    }
    pthread_mutex_unlock(&lock);
    if (!n) return 0;
    int sent=qc_datagram_sendv(b->q,vec,n);
    if (sent<0) {
        if (!fast[0] && b->out[0].slots[b->out[0].head].original) {
            pthread_mutex_lock(&lock);
            b->state.failed=1;
            pthread_mutex_unlock(&lock);
            (void)send(b->dg,"",0,MSG_DONTWAIT|MSG_NOSIGNAL);
            return 1;
        }
        b->loss.queue++;
        sent=1;
    }
    if (!sent) return 0;
    now=now_us();
    first=UINT64_MAX;
    pthread_mutex_lock(&lock);
    for (int i=0;i<sent;i++) {
        retire(b->out+fast[i],&first);
        b->burst=fast[i]==1 ? b->burst+1 : 0;
    }
    dg_delay(b,first,now);
    int more=(!b->state.failed && b->out[0].n) || b->out[1].n || b->out[2].n;
    int notify=b->waiting && b->out[0].cap-b->out[0].n>=4;
    if (notify) b->waiting=0;
    pthread_mutex_unlock(&lock);
    if (notify) {
        ssize_t rc;
        do rc=send(b->dg,"",0,MSG_DONTWAIT|MSG_NOSIGNAL); while (rc<0 && errno==EINTR);
    }
    return more;
}

static void ready(void *arg) {
    struct bridge *b=arg;
    size_t max=qc_datagram_max(b->q);
    pthread_mutex_lock(&lock);
    b->max_datagram=max;
    b->ready=1;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
}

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

/* Android может ограничить SO_SNDBUF пары. Только на EAGAIN
 * откладываем шифротекст до POLLOUT. Очередью владеет один pump.
 * Отправлять следующие пакеты в обход головы нельзя. */
static int deliver_dg(struct bridge *b,const uint8_t *p,size_t n) {
    ssize_t sent;
    do sent=send(b->dg,p,n,MSG_NOSIGNAL|MSG_DONTWAIT); while (sent<0 && errno==EINTR);
    if (sent<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
    if (sent!=(ssize_t)n) b->loss.queue++;
    return 1;
}
static void datagram(void *arg, const uint8_t *p, size_t n) {
    struct bridge *b=arg;
    if (b->dg<0 || n<=32 || n>1250) return;
    if (!b->in.first && deliver_dg(b,p,n)) return;
    struct queued_dg *v=b->in.count<(b->wide ? 1024u : 512u) ? copy_dg(p,n) : NULL;
    if (v) append_dg(&b->in,v);
    else b->loss.queue++;
}
static void drain_dg(struct bridge *b) {
    uint64_t now=now_us();
    while (b->in.first) {
        struct queued_dg *v=b->in.first;
        if (now-v->at>=40000) b->loss.queue++;
        else if (!deliver_dg(b,v->packet,v->n)) break;
        free(pop_dg(&b->in));
    }
}

static void closed(void *arg,int reason,const char *why) {
    struct bridge *b=arg;
    b->loss.reason=reason;
    if (reason==QC_CLOSE_PEER && why) {
        const char *code=strstr(why,"0x");
        if (code) {
            size_t n=strspn(code+2,"0123456789abcdefABCDEF");
            if (n && n<=16) memcpy(b->loss.peer_code,code,n+2);
        }
    }
    b->dead=1;
}
static const struct qc_ops ops = { .on_closed=closed, .on_datagram = datagram, .on_handshake = ready, .on_stream_data = receive };

static void *pump(void *arg) {
    struct bridge *b = arg;
    b->out[0]=(struct tx_ring){.slots=b->normal,.cap=sizeof b->normal/sizeof *b->normal};
    b->out[1]=(struct tx_ring){.slots=b->fast,.cap=sizeof b->fast/sizeof *b->fast};
    b->out[2]=(struct tx_ring){.slots=b->acks,.cap=4};
    if (!b->server && b->dg>=0) {
        qc_set_packet_observer(b->q,outcome,b);
        qc_set_delivery_observer(b->q,feedback,b);
    }
    int opened = b->server;
    struct timespec prev={0};
    uint64_t kernel=0,queue=0;
    while (!b->dead) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC,&now);
        /* Потери попадают даже в снимок короткой сессии. */
        if (b->probe || now.tv_sec!=prev.tv_sec || kernel!=qc_rxq_drops(b->q) || queue!=b->loss.queue) {
            prev=now;
            kernel=qc_rxq_drops(b->q);
            queue=b->loss.queue;
            snapshot(b);
        }
        if (b->ready && !opened) {
            int64_t sid;
            if (qc_stream_open(b->q, &sid) || sid != 0) break;
            opened = 1;
        }
        size_t room = opened ? qc_stream_room(b->q, 0) : 0;
        /* Запас для повторной передачи растёт вместе с BDP. До
         * первого выхода в сеть держим не более 256 КиБ. */
        if (room) {
            size_t pending=qc_stream_unsent(b->q,0);
            size_t left=pending<262144 ? 262144-pending : 0;
            if (room>left) room=left;
        }
        struct pollfd f[3] = {
            [2] = { .fd = b->dg, .events = (short)(POLLIN | (b->in.first ? POLLOUT : 0)) },
            [0] = { .fd = qc_fd(b->q), .events = POLLIN },
            { .fd = b->fd, .events = (short)((room ? POLLIN : POLLRDHUP) | (b->n ? POLLOUT : 0)) }
        };
        /* Пробуждаемся по ближайшему сроку. Только истечение срока
         * установки соединения останавливает pump. */
        uint64_t dial=b->ready ? 0 : b->dial_until;
        uint64_t expiry=dial ? dial : UINT64_MAX;
        int more=b->dg>=0 && send_queued(b,&expiry);
        if (b->dead) break;
        uint64_t ns=more ? 0 : qc_timeout_ns(b->q);
        if (expiry!=UINT64_MAX) {
            uint64_t us=now_us();
            if (dial && us>=dial) break;
            uint64_t left=expiry>us ? (expiry-us)*1000 : 0;
            if (ns>left) ns=left;
        }
        if (b->in.first && ns>10000000) ns=10000000;
        if (ns>1000000000) ns=1000000000;
        struct timespec wait={.tv_sec=ns/1000000000,.tv_nsec=ns%1000000000};
        int rc=ppoll(f,3,&wait,NULL);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || (f[1].revents & (POLLERR|POLLHUP|POLLRDHUP))) break;
        if (b->in.first) drain_dg(b);
        if (f[0].revents && qc_on_readable(b->q)) break;
        if (!qc_timeout_ns(b->q) && qc_on_timer(b->q)) break;
        if (b->ready && b->dg>=0) {
            size_t max=qc_datagram_max(b->q);
            if (max!=b->max_datagram) {
                pthread_mutex_lock(&lock);
                b->max_datagram=max;
                pthread_mutex_unlock(&lock);
            }
        }
        if (f[2].revents & POLLIN) {
            ssize_t n = recv(b->dg, b->tx, 1132, 0);
            if (n > 0) (void)qc_datagram_send(b->q, b->tx, (size_t)n);
            /* Пустая датаграмма будит pump. Даём срочной очереди доступ
             * к окну до очередной записи в STREAM. */
            if (!n) (void)send_queued(b,&expiry);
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
            ssize_t n = recv(b->fd, b->tx, room < sizeof(b->tx) ? room : sizeof(b->tx), 0);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n <= 0 || qc_stream_send(b->q, 0, b->tx, (size_t)n, 0) != n) break;
        }
    }
    snapshot(b);
    qc_close(b->q, 0);
    pthread_mutex_lock(&lock);
    struct bridge **ptr=&head;
    while (*ptr!=b) ptr=&(*ptr)->next;
    *ptr=b->next;
    b->monitor->closed=1;
    pthread_cond_broadcast(&changed);
    if (!--b->monitor->refs) free(b->monitor);
    pthread_mutex_unlock(&lock);
    while (b->in.first) free(pop_dg(&b->in));
    qc_free(b->q);
    close(b->fd);
    if (b->dg >= 0) close(b->dg);
    free(b);
    return NULL;
}

/* close(fd) только будит отделённый поток. Если CLI сразу выйдет,
 * хаб останется ждать Finished до тайм-аута. После SHUT_WR ждём
 * закрытия второго конца пары в pump, уже после qc_close. Данные
 * в очереди чтения не означают, что CONNECTION_CLOSE отправлен. */
void xs_quic_close(int fd) {
    if (!shutdown(fd, SHUT_WR)) {
        struct pollfd p = { .fd = fd, .events = POLLRDHUP };
        uint64_t now = now_us(), until = now + 1000000;
        while (now < until && poll(&p, 1, (int)((until - now + 999)/1000)) < 0 && errno == EINTR)
            now = now_us();
        close(fd);
        return;
    }
    /* Если SHUT_WR недоступен, будим pump полным закрытием. Номер fd
     * может сразу занять другая сессия, поэтому ждём по монитору. */
    struct timespec end;
    clock_gettime(CLOCK_REALTIME,&end);
    end.tv_sec++;
    pthread_mutex_lock(&lock);
    struct bridge *b=lookup(fd);
    struct xs_quic_monitor *m=b ? b->monitor : NULL;
    close(fd);
    if (m) {
        m->refs++;
        while (!m->closed)
            if (pthread_cond_timedwait(&changed,&lock,&end)) break;
        if (!--m->refs) free(m);
    }
    pthread_mutex_unlock(&lock);
}

static int start(struct bridge *b, int *dg) {
    int fd[2], pair[2], cap = 1<<20;
    b->monitor=calloc(1,sizeof *b->monitor);
    if (!b->monitor) goto fail;
    b->monitor->refs=1;
    b->dg = -1;
    if (dg) {
        *dg = -1;
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, pair)) goto fail;
        b->dg = pair[0];
        b->app_dg=*dg=pair[1];
        /* Linux ограничивает AF_UNIX/DGRAM буфером отправителя.
         * Android может зажать размеры или запретить настройку. */
        for (int j=0;j<2;j++) {
            (void)setsockopt(pair[j],SOL_SOCKET,SO_SNDBUF,&cap,sizeof cap);
            (void)setsockopt(pair[j],SOL_SOCKET,SO_RCVBUF,&cap,sizeof cap);
        }
    }
    if (!socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fd)) {
        b->fd = fd[0];
        b->client = fd[1];
        pthread_t th;
        pthread_mutex_lock(&lock);
        if (!pthread_create(&th, NULL, pump, b)) {
            b->next=head;
            head=b;
            pthread_mutex_unlock(&lock);
            pthread_detach(th);
            return fd[1];
        }
        pthread_mutex_unlock(&lock);
        close(fd[0]);
        close(fd[1]);
    }
    if (dg) { close(*dg); *dg = -1; close(b->dg); }
fail:
    free(b->monitor);
    qc_free(b->q);
    free(b);
    return -1;
}

static int connect_quic(const struct qc_cfg *cfg, int *dg, const struct xs_conf *cfx,unsigned timeout_ms) {
    struct bridge *b = calloc(1, sizeof(*b));
    if (!b) return -1;
    if (timeout_ms) b->dial_until=now_us()+(uint64_t)timeout_ms*1000;
    struct qc_cfg c = *cfg;
    c.alpn = "xsteer/2";
    c.datagram_max = dg ? (cfg->datagram_max ? cfg->datagram_max : 1200) : 0;
    c.flow_manual = 1;
    c.max_stream_data = c.max_data = sizeof(b->rx);
    c.max_window = c.max_stream_window = sizeof(b->rx);
    /* Хаб увеличивает окно приёма до 8 МиБ. Блоки выделяются
     * по мере записи и живут до ACK, независимо от окна приёма C. */
    c.send_buf = 8u<<20;
    c.early_data = 0;
    c.bbr = !c.brutal_bps;
    b->brutal=!!c.brutal_bps;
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
void xs_quic_close(int fd) { close(fd); }
struct xs_quic_monitor *xs_quic_track(int fd,xs_quic_delay delay,void *arg) {
    (void)fd; (void)delay; (void)arg; return NULL;
}
int xs_quic_offer(int fd) { (void)fd; return 0; }
void xs_quic_tun(int fd,int wide) { (void)fd; (void)wide; }
struct xs_quic_state xs_quic_state(int fd,unsigned ack_run,unsigned measured) {
    (void)fd; (void)ack_run; (void)measured;
    return (struct xs_quic_state){0};
}
int xs_quic_fallback(int fd,uint8_t *p,uint64_t *at,uint64_t *bytes) {
    (void)fd; (void)p; (void)at; (void)bytes; return 0;
}
int xs_quic_write(int fd,int dg,const uint8_t *sealed,size_t n,uint64_t at,const uint8_t *ip,size_t len) {
    (void)fd; (void)dg; (void)sealed; (void)n; (void)at; (void)ip; (void)len; return 0;
}
int xs_quic_datagrams(int fd) { (void)fd; return 0; }
unsigned xs_quic_pending(int fd,uint32_t *loss) { (void)fd; (void)loss; return 0; }
struct xs_quic_loss xs_quic_loss(struct xs_quic_monitor *m,int release) {
    (void)m; (void)release; return (struct xs_quic_loss){0};
}
unsigned xs_quic_send(int fd,int dg,const struct xs_quic_dg *v,unsigned count,uint64_t *bytes) {
    (void)fd; (void)dg; (void)v; (void)bytes; return count;
}
void xs_quic_probe_stats(int fd) { (void)fd; }
int xs_quic_stats(int fd, struct qc_stats *out) { (void)fd; (void)out; return -1; }
static int connect_quic(const struct qc_cfg *cfg, int *dg, const struct xs_conf *cfx,unsigned ms) { (void)ms; (void)cfx; (void)cfg; (void)dg; return -1; }
#endif


int xs_quic_connect(const struct qc_cfg *cfg, int *dg) {
    return connect_quic(cfg,dg,NULL,0);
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
    return xs_quic_dial(c,q,dg,0);
}
int xs_quic_dial(const struct xs_conf *c,struct qc_cfg *q,int *dg,unsigned timeout_ms) {
    if (!*c->tls_name) return connect_quic(q,dg,c,timeout_ms);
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
    return connect_quic(&cfg,dg,c,timeout_ms);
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
