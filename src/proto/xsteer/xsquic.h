#ifndef STEER_XSQUIC_H
#define STEER_XSQUIC_H
#include "quic.h"
/* DATAGRAM с полем длины до двух байт, заголовком канала и AEAD. */
enum { XS_TUN_DG_FRAME=3+32+1218 };
struct xs_conf;
struct xs_quic_monitor;
struct xs_quic_loss {
    uint64_t queue, kernel;
    int reason; /* QC_CLOSE_* */
    char peer_code[19]; /* 0x и до 16 цифр, без текста пира */
};
typedef void (*xs_quic_delay)(void *arg,uint64_t start,uint64_t end);
struct xs_quic_monitor *xs_quic_track(int fd,xs_quic_delay delay,void *arg);
int xs_quic_datagrams(int fd);
int xs_quic_offer(int fd);
struct xs_quic_state {
    uint64_t bdp, bulk_until;
    uint32_t permille;
    unsigned room;
    size_t max;
    int failed;
};
void xs_quic_tun(int fd,int wide);
struct xs_quic_state xs_quic_state(int fd,unsigned ack_run,unsigned measured);
int xs_quic_fallback(int fd,uint8_t *p,uint64_t *at,uint64_t *bytes);
/* Данные обычной очереди до подтверждения приёма транспортом. */
int xs_quic_write(int fd,int dg,const uint8_t *sealed,size_t n,uint64_t at,
                  const uint8_t *original,size_t len);
unsigned xs_quic_pending(int fd,uint32_t *loss);
struct xs_quic_loss xs_quic_loss(struct xs_quic_monitor *m,int release);
int xs_tcp_peer(const struct xs_conf *c, int fd, const char *host);
int xs_tcp_profile(const struct xs_conf *c, int fd);
int xs_quic_profile(const struct xs_conf *c, struct qc_cfg *q, int *dg);
int xs_quic_dial(const struct xs_conf *c, struct qc_cfg *q, int *dg, unsigned timeout_ms);
/* Для коротких команд дождаться отправки CONNECTION_CLOSE перед выходом. */
void xs_quic_close(int fd);
struct xs_quic_dg {
    const uint8_t *data;
    size_t n;
    int fast;
    uint64_t at;
};
/* Возвращает число отказов, добавляет в bytes принятую нагрузку xtun. */
unsigned xs_quic_send(int fd,int dg,const struct xs_quic_dg *v,unsigned count,uint64_t *bytes);
void xs_quic_probe_stats(int fd);
int xs_quic_stats(int fd, struct qc_stats *out);
int xs_quic_connect(const struct qc_cfg *cfg, int *dg);
#ifdef QC_WITH_SERVER
int xs_quic_serve(const struct qc_srv_cfg *cfg, uint16_t *port, int *dg);
#endif
#endif
