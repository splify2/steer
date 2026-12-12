#ifndef STEER_XSQUIC_H
#define STEER_XSQUIC_H
#include "quic.h"
#include "xsconf.h"
int xs_quic_stats(int fd, struct qc_stats *out);
int xs_quic_connect(const struct qc_cfg *cfg, int *dg);
static inline int xs_quic_client(struct qc_cfg *q, const struct xs_conf *c, int *dg) {
    if (c->ca_len) {
        q->insecure=0;
        q->ca_pem=(const uint8_t *)c->ca_pem;
        q->ca_pem_n=c->ca_len;
        q->sni=q->host;
    }
    return xs_quic_connect(q,dg);
}
#ifdef QC_WITH_SERVER
int xs_quic_serve(const struct qc_srv_cfg *cfg, uint16_t *port, int *dg);
#endif
#endif
