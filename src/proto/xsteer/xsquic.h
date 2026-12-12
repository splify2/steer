#ifndef STEER_XSQUIC_H
#define STEER_XSQUIC_H
#include "quic.h"
int xs_quic_connect(const struct qc_cfg *cfg);
#ifdef QC_WITH_SERVER
int xs_quic_serve(const struct qc_srv_cfg *cfg, uint16_t *port);
#endif
#endif
