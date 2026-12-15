#ifndef STEER_XSQUIC_H
#define STEER_XSQUIC_H
#include "quic.h"
struct xs_conf;
struct xs_quic_monitor;
struct xs_quic_loss {
    uint64_t queue, kernel;
    int reason; /* QC_CLOSE_* */
    char peer_code[19]; /* 0x и до 16 цифр, без текста пира */
};
struct xs_quic_monitor *xs_quic_track(int fd);
struct xs_quic_loss xs_quic_loss(struct xs_quic_monitor *m,int release);
int xs_tcp_peer(const struct xs_conf *c, int fd, const char *host);
int xs_tcp_profile(const struct xs_conf *c, int fd);
int xs_quic_profile(const struct xs_conf *c, struct qc_cfg *q, int *dg);
int xs_quic_send(int fd,int dg,const uint8_t *p,size_t n,int fast);
int xs_quic_stats(int fd, struct qc_stats *out);
int xs_quic_connect(const struct qc_cfg *cfg, int *dg);
#ifdef QC_WITH_SERVER
int xs_quic_serve(const struct qc_srv_cfg *cfg, uint16_t *port, int *dg);
#endif
#endif
