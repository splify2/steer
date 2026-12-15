/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_SOCKS_UDP_H
#define STEER_LAB_SOCKS_UDP_H
#include "datagram_routes.h"
#include "socks_address.h"
#define STEER_LAB_SOCKS_ASSOCIATIONS 16u
#define STEER_LAB_SOCKS_TARGETS 8u
struct loop_timer;
struct steer_lab_socks_udp;
struct steer_lab_socks_udp_options {
    struct loop *loop;
    struct loop_timer *work;
    struct steer_pv1_host *buffers;
    struct steer_draft_datagram_router *router;
    struct steer_lab_socks_drops *drops;
    unsigned *live;
    unsigned idle_ms;
};
/* Flow destination is the TCP source as a placeholder, never route permission.
 * tcp_fd is borrowed until close. On admission, bound is the actual UDP relay. */
uint8_t steer_lab_socks_udp_create(const struct steer_lab_socks_udp_options *,
    const struct steer_pv1_flow_metadata *,int tcp_fd,const struct s5_address *hint,
    struct s5_address *bound,struct steer_lab_socks_udp **);
int steer_lab_socks_udp_activate(struct steer_lab_socks_udp *);
long steer_lab_socks_udp_remaining(const struct steer_lab_socks_udp *);
void steer_lab_socks_udp_close(struct steer_lab_socks_udp *);
/* Owner turn after callbacks: dispatch completions and, on close, collect. */
void steer_lab_socks_udp_advance(struct steer_lab_socks_udp **);
#endif
