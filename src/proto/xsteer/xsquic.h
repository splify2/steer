#ifndef STEER_XSQUIC_H
#define STEER_XSQUIC_H
#include "quic.h"
struct xs_conf;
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
