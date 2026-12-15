/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_SOCKS_ADDRESS_H
#define STEER_LAB_SOCKS_ADDRESS_H
#include "codec.h"
#include <steer/draft/flow_v1.h>
#include <netinet/in.h>
#include <string.h>

#define STEER_LAB_SOCKS_HEADER_MAX (5u + 255u + 2u)
#define STEER_LAB_SOCKS_UDP_PAYLOAD 16384u
#define STEER_LAB_SOCKS_UDP_WIRE (STEER_LAB_SOCKS_UDP_PAYLOAD + STEER_LAB_SOCKS_HEADER_MAX)

struct steer_lab_socks_drops { uint64_t fragments, invalid, oversized, policy, busy; };

static inline struct steer_pv1_endpoint socks_endpoint(const struct s5_address *a)
{
    return (struct steer_pv1_endpoint){.size=sizeof(struct steer_pv1_endpoint),
        .version=STEER_PV1_DRAFT_LAYOUT, .tag=a->type == 1 ? STEER_PV1_ENDPOINT_IPV4 :
            a->type == 4 ? STEER_PV1_ENDPOINT_IPV6 : STEER_PV1_ENDPOINT_DOMAIN,
        .address={a->bytes,a->length}, .port=a->port};
}
static inline struct s5_address socks_address(const struct steer_pv1_endpoint *e)
{
    struct s5_address a = {.type=e->tag == STEER_PV1_ENDPOINT_IPV4 ? 1 :
        e->tag == STEER_PV1_ENDPOINT_IPV6 ? 4 : 3, .port=e->port};
    if (e->address.len <= sizeof(a.bytes)) {
        a.length = (uint8_t)e->address.len;
        memcpy(a.bytes, e->address.data, a.length);
    }
    return a;
}
static inline struct s5_address socks_sockaddr(const struct sockaddr_storage *s)
{
    struct s5_address a = {0};
    if (s->ss_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)s;
        a.type=1; a.length=4; a.port=ntohs(v4->sin_port);
        memcpy(a.bytes, &v4->sin_addr, a.length);
    } else if (s->ss_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)s;
        if (v6->sin6_scope_id) return a;
        a.type=4; a.length=16; a.port=ntohs(v6->sin6_port);
        memcpy(a.bytes, &v6->sin6_addr, a.length);
    }
    return a;
}
static inline socklen_t socks_numeric(const struct s5_address *a, struct sockaddr_storage *s)
{
    memset(s, 0, sizeof(*s));
    if (a->type == 1 && a->length == 4) {
        struct sockaddr_in *v4 = (struct sockaddr_in *)s;
        v4->sin_family=AF_INET; v4->sin_port=htons(a->port);
        memcpy(&v4->sin_addr,a->bytes,a->length);
        return sizeof(*v4);
    }
    if (a->type == 4 && a->length == 16) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)s;
        v6->sin6_family=AF_INET6; v6->sin6_port=htons(a->port);
        memcpy(&v6->sin6_addr,a->bytes,a->length);
        return sizeof(*v6);
    }
    return 0;
}
#endif
