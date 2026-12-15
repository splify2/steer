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
    uint64_t start, total, lost;
    uint32_t permille;
    int started;
};
static inline void xs_loss_event(struct xs_loss_window *w,uint64_t ms,int lost) {
    if (!w->started || ms-w->start>3000)
        *w=(struct xs_loss_window){.start=ms,.started=1};
    w->total++;
    w->lost+=!!lost;
    if (ms-w->start>=1000 && w->total>=32) {
        w->permille=(uint32_t)(1000*w->lost/w->total);
        if (!w->permille && w->lost) w->permille=1;
        w->start=ms;
        w->total=w->lost=0;
    }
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
