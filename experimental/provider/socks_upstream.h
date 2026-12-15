/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_SOCKS_UPSTREAM_H
#define STEER_LAB_SOCKS_UPSTREAM_H
#include "socks_address.h"
#include "datagram_routes.h"

struct steer_draft_datagram_runtime;
struct steer_lab_socks_upstream {
    struct s5_address server; /* trusted numeric bootstrap, not the routed target */
    const char *user, *password;
    struct steer_lab_socks_drops *drops;
    struct loop *loop;
    struct steer_draft_datagram_runtime *datagrams;
    struct steer_draft_binding_lease *udp_lease;
};
const struct steer_pv1_datagram_backend_api *steer_lab_socks_datagram_backend(void);
#endif
