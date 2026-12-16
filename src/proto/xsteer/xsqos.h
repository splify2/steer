#ifndef STEER_XSQOS_H
#define STEER_XSQOS_H
#include "xsconf.h"

/* Классы потоков и восстановление порядка общие для всех соединений
 * выхода. У каждой пары ключей DATAGRAM своя нумерация групп FEC. */
enum { XQ_NORMAL, XQ_FAST, XQ_BULK, XQ_ACK, XQ_ORDERED=7, XQ_REPAIR=8 };
struct xq_table;
struct xq_group {
    uint32_t id;
    uint8_t mask, original, count, parity;
    uint16_t size;
    long long at;
    uint8_t data[1091];
};
enum { XQ_PROBE=9, XQ_ECHO=10, XQ_BULK_REPAIR=11, XQ_ROW=1211 };
struct xq_bulk_tx {
    uint32_t id;
    unsigned index, k, size;
    uint8_t checks[3][XQ_ROW];
};
struct xq_fec {
    struct xq_bulk_tx bulk;
    struct xq_bulk_rx *decoder;
    struct xq_group send, rx[16];
    unsigned index, longest;
};
typedef void (*xq_emit)(void *,const uint8_t *,size_t);
struct xq_table *xq_create(void);
enum xq_metric { XQ_WAIT, XQ_WRITE, XQ_STREAM, XQ_DATAGRAM, XQ_DEVICE, XQ_METRICS };
void xq_measure(struct xq_table *,enum xq_metric,uint64_t start,uint64_t end);
/* Все соединения выхода разделяют классификатор. Нумеровать может только хаб. */
struct xq_decision { int kind, transition; uint32_t flow, seq; };
struct xq_decision xq_decide(struct xq_table *,const struct xs_conf *,const uint8_t *,size_t,long long,int sequence);
int xq_ack_batch(const uint8_t *,size_t);
int xq_pure_ack(const uint8_t *,size_t);
enum { XQ_STREAM_ONLY=1, XQ_LEGACY=2, XQ_XLD1=3 };
struct xq_aqm {
    uint32_t flow;
    uint64_t last, competing_until, signal_after, next;
    unsigned count;
};
size_t xq_budget(uint64_t bdp);
int xq_reject(struct xq_aqm *,uint8_t *,size_t,uint32_t flow,uint64_t us,uint64_t wait,unsigned left);
void xq_update(struct xq_table *,unsigned id,uint64_t bdp,int protect,int blocked,size_t max_datagram);
size_t xq_used(struct xq_table *,unsigned id,int kind);
/* При нехватке места у TCP вернуть -2 и срок повтора читателю TUN.
 * Читатель и один из писателей работают в одном цикле событий. */
int xq_admit(struct xq_table *,struct xq_decision,uint32_t hash,const uint8_t *,size_t,
             uint64_t at,uint64_t now,uint64_t *deadline,int *wake);
void xq_resume(struct xq_table *,unsigned id,int mode);
unsigned xq_lane(struct xq_table *,unsigned id,int mode);
int xq_push(struct xq_table *,int kind,uint32_t hash,const uint8_t *,size_t,uint64_t us,int *wake);
unsigned xq_read_limit(struct xq_table *,unsigned id);
int xq_full(struct xq_table *,unsigned id);
int xq_ready(struct xq_table *,unsigned id);
int xq_direct(struct xq_table *,unsigned id);
int xq_fast(struct xq_table *,unsigned id,uint8_t *,size_t,uint64_t us,unsigned normal,int *ack,uint64_t *at);
/* batch = -1 для первого пакета, далее тип очереди первого пакета. */
int xq_next(struct xq_table *,unsigned id,uint8_t *,size_t,int *kind,uint64_t us,int batch,uint64_t *at);
int xq_pop(struct xq_table *,unsigned id,uint8_t *,size_t,int *kind,uint64_t us);
uint32_t xq_rate(uint32_t *sample,uint32_t delivered,int bulk);
void xq_destroy(struct xq_table *);
int xq_observe(struct xq_table *,const struct xs_conf *,const uint8_t *,size_t,long long);
unsigned xq_report(struct xq_table *,uint8_t *out,long long);
int xq_order(struct xq_table *,const uint8_t *,size_t,long long,xq_emit,void *);
int xq_wait(struct xq_table *,long long now,int cap);
void xq_tick(struct xq_table *,long long,xq_emit,void *);
void xq_encode(struct xq_fec *,const uint8_t *,size_t,uint32_t,xq_emit,void *);
int xq_decode(struct xq_table *,struct xq_fec *,const uint8_t *,size_t,long long,xq_emit,void *);
typedef int (*xq_send)(void *,const uint8_t *,size_t);
int xq_bulk_send(struct xq_bulk_tx *,const uint8_t *,size_t,uint32_t loss,xq_send,void *);
int xq_bulk_receive(struct xq_table *,struct xq_fec *,const uint8_t *,size_t,long long,xq_emit,void *);
int xq_bulk_wait(const struct xq_fec *,long long,int);
void xq_bulk_tick(struct xq_table *,struct xq_fec *,long long,xq_emit,void *);
void xq_reset(struct xq_table *,struct xq_fec *);
#endif
