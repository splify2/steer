#ifndef STEER_XSRATE_H
#define STEER_XSRATE_H
#include "xsconf.h"

/* conf.ReceiveHistory. Сохранённое значение никогда не экспортируется в xs2. */
static inline uint32_t xs_rate(const struct xs_conf *c,int64_t now) {
    if (c->receive_kbps) return c->receive_kbps;
    return c->measured>0 && now>=c->measured && now-c->measured<86400 &&
           c->cached_kbps<=10000000 ? c->cached_kbps : 0;
}
/* В XSN нет отдельного флага Override. При известной скорости ноды
 * оставляем автоматический xtun на системном TCP/BBR (заявка 0).
 * Rate не является пропускной способностью последней мили. */
static inline uint32_t xs_tun_rate(const struct xs_conf *c,int64_t now) {
    return c->node_kbps ? c->receive_kbps : xs_rate(c,now);
}
static inline void xs_record(struct xs_conf *c,int64_t now,uint32_t kbps) {
    if (c->receive_kbps) return;
    uint32_t old=xs_rate(c,now);
    if (kbps>10000000) kbps=10000000;
    c->cached_kbps=old ? (old+3*kbps)/4 : kbps;
    c->measured=now;
}

/* События ACK и потери из QUIC. Нулевое время допустимо и в первом
 * интервале. Между интервалами сохраняем последнюю законченную оценку. */
struct xs_loss_window {
    uint64_t start, total, lost, last_event, events;
    uint32_t permille;
    int started;
};
static inline int xs_high_loss(const struct xs_loss_window *w) {
    return w->events>=2 && w->total>=64 && 1000*w->lost>=40*w->total;
}
/* Одно уведомление QUIC может включать сразу серию потерь. Время в нс. */
static inline int xs_loss_update(struct xs_loss_window *w,uint64_t ns,unsigned acked,unsigned lost) {
    if (!w->started || ns-w->start>3000000000ULL)
        *w=(struct xs_loss_window){.start=ns,.started=1};
    w->total+=acked+lost;
    w->lost+=lost;
    if (lost && (!w->events || ns-w->last_event>=1000000)) {
        w->events++;
        w->last_event=ns;
    }
    int protect=lost && w->total>=32 && w->events>=3 && 1000*w->events>=3*w->total;
    if (ns-w->start>=1000000000 && w->total>=32) {
        uint32_t rate=(uint32_t)(1000*w->lost/w->total);
        if (!rate && w->lost) rate=1;
        *w=(struct xs_loss_window){.start=ns,.started=1,.permille=rate};
    }
    return protect;
}
static inline void xs_loss_event(struct xs_loss_window *w,uint64_t ms,int lost) {
    xs_loss_update(w,ms*1000000,!lost,!!lost);
}

struct xs_delivery {
    struct xs_loss_window sample;
    uint64_t samples[17],base,normal,early_until,last,previous;
    unsigned count;
    uint64_t start,delivered,bdp,bulk_until;
    int started;
};

static inline void xs_rtt_sample(struct xs_delivery *m,uint64_t at,uint64_t rtt) {
    if (!rtt || (m->last==at && m->previous) || m->previous==rtt) return;
    if (rtt>=m->base*3/4) m->normal=at;
    else {
        m->early_until=at+3000000000ULL;
        if (at-m->normal<3000000000ULL) return;
    }
    m->last=at;
    m->previous=rtt;
    unsigned i=m->count++;
    while (i && m->samples[i-1]>rtt) {
        m->samples[i]=m->samples[i-1];
        i--;
    }
    m->samples[i]=rtt;
    if (m->count==17) {
        if (!m->base || m->samples[8]<m->base) m->base=m->samples[8];
        m->count=0;
    }
}
static inline void xs_delivered(struct xs_delivery *m,uint64_t at,uint64_t bytes,uint64_t base) {
    uint64_t dt=at-m->start;
    if (!m->started || (dt>4*base && dt>1000000000)) {
        m->start=at;
        m->started=1;
        m->bdp=m->delivered=0;
        return;
    }
    m->delivered+=bytes;
    if (base && dt>=base && dt>=20000000) {
        uint64_t v=m->delivered*(base/1000)/(dt/1000);
        if (v<m->bdp) v+=(m->bdp-v)*3/4;
        m->bdp=v;
        m->start=at;
        m->delivered=0;
    }
}
static inline void xs_feedback(struct xs_delivery *m,int wide,uint64_t at,unsigned acked,
                               unsigned lost,uint64_t bytes,uint64_t minimum) {
    if (acked) xs_delivered(m,at,bytes,at<m->bulk_until && m->base ? m->base : minimum);
    int protect=xs_loss_update(&m->sample,at,acked,lost);
    /* Как OnCongestionEventEx: highLoss смотрит на выборку ПОСЛЕ update. */
    if (wide && lost && (protect || (xs_high_loss(&m->sample) && at<m->early_until)))
        m->bulk_until=at+3000000000ULL;
}

struct xs_probe_rate {
    uint64_t start, bytes;
    unsigned worker;
    int multiple;
    uint32_t rate;
};
static inline uint32_t xs_sample_piece(struct xs_probe_rate *p,uint64_t now,unsigned worker,size_t n) {
    if (p->rate) return 0;
    if (!p->bytes) p->worker=worker;
    else if (p->worker!=worker) p->multiple=1;
    p->bytes+=n;
    if (!p->multiple || now<p->start+1000 || p->bytes<524288) return 0;
    uint64_t value=p->bytes*8/(now-p->start);
    p->rate=value>10000000 ? 10000000 : (uint32_t)value;
    return p->rate;
}
void xs_history_load(struct xs_conf *,const char *dir);
void xs_history_save(const struct xs_conf *,const char *dir);
#endif
