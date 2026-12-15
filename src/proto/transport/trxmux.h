/* Внутренний интерфейс двух вариантов транспорта XHTTP. */
#ifndef STEER_TRXMUX_H
#define STEER_TRXMUX_H
#include "transport.h"
enum xh_request_kind { XH_DOWN, XH_UP, XH_POST };
enum xhttp_mode xhttp_mode_of(const struct tr_node *n);
int xh_same_node(const struct tr_node *a, const struct tr_node *b);
char *xh_copy_node(struct tr_node *out, const struct tr_node *n, size_t extra);
int xh_prepare(struct xh_request_state *x, const struct tr_node *n, enum xhttp_mode mode, char id[40]);
int xh_headers(struct xh_request_state *x, struct h2 *h, const struct h2_io *io,
               enum xh_request_kind kind, const unsigned char *data, size_t n);
/* Только packet-up сам режет крупную запись на отдельные запросы. */
static inline int xhttp_big_write(const struct transport *t) {
    return t->xh.req.mode == XH_PACKET_UP;
}
extern const struct transport_ops tr_xmux;
#endif
