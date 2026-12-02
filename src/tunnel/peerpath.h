/* Linux underlay evidence for helper watchers. A notification alone is never
 * a verdict: look up the marked route to the peer after the change. No DNS,
 * no packets to the peer and no subscription to neighbour/packet events. */
#ifndef STEER_PEERPATH_H
#define STEER_PEERPATH_H
#include <arpa/inet.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <linux/if.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "sockmark.h"
#include "thrstack.h"

enum { PEER_UNKNOWN, PEER_UP, PEER_DOWN, PEER_MOVED };
struct peer_path { int ifindex, state; };

static inline int peer_nl(unsigned groups) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return -1;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_groups = groups };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) return fd;
    close(fd);
    return -1;
}

static inline int peer_if_state(int ifindex) {
    struct ifreq r = { .ifr_ifindex = ifindex };
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return PEER_UNKNOWN;
    int rc = ioctl(fd, SIOCGIFNAME, &r);
    if (!rc) rc = ioctl(fd, SIOCGIFFLAGS, &r);
    int err = errno;
    close(fd);
    if (rc < 0) return (err == ENODEV || err == ENXIO) ? PEER_DOWN : PEER_UNKNOWN;
    return (r.ifr_flags & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING) ? PEER_UP : PEER_DOWN;
}

static inline void peer_attr(void *buf, unsigned type, const void *value, size_t len) {
    struct nlmsghdr *h = buf;
    struct rtattr *a = (void *)((char *)buf + NLMSG_ALIGN(h->nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(len);
    memcpy(RTA_DATA(a), value, len);
    h->nlmsg_len = NLMSG_ALIGN(h->nlmsg_len) + RTA_ALIGN(a->rta_len);
}

static inline struct peer_path peer_route(const char *host, uint32_t mark) {
    struct peer_path r = {0};
    struct {
        struct nlmsghdr h;
        struct rtmsg rt;
        unsigned char attrs[RTA_SPACE(16) + RTA_SPACE(4)];
    } q = { .h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), .nlmsg_type = RTM_GETROUTE,
                   .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 } };
    unsigned char ip[16];
    if (inet_pton(AF_INET, host, ip) == 1) q.rt.rtm_family = AF_INET;
    else if (inet_pton(AF_INET6, host, ip) == 1) q.rt.rtm_family = AF_INET6;
    else return r;
    q.rt.rtm_dst_len = q.rt.rtm_family == AF_INET ? 32 : 128;
    peer_attr(&q, RTA_DST, ip, q.rt.rtm_dst_len / 8);
    mark = steer_own_mark(mark);
    if (mark) peer_attr(&q, RTA_MARK, &mark, sizeof(mark));
    int fd = peer_nl(0);
    if (fd < 0) return r;
    struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    struct pollfd p = { .fd = fd, .events = POLLIN };
    union { struct nlmsghdr h; unsigned char data[4096]; } b;
    struct sockaddr_nl from = {0};
    socklen_t slen = sizeof(from);
    int n = 0;
    if (sendto(fd, &q, q.h.nlmsg_len, 0, (void *)&kernel, sizeof(kernel)) >= 0 && poll(&p, 1, 100) > 0)
        n = (int)recvfrom(fd, b.data, sizeof(b.data), MSG_TRUNC, (void *)&from, &slen);
    close(fd);
    if (from.nl_pid || n < 0 || (size_t)n > sizeof(b.data) || !NLMSG_OK(&b.h, n) || b.h.nlmsg_seq != 1)
        return r;
    if (b.h.nlmsg_type == NLMSG_ERROR && b.h.nlmsg_len >= NLMSG_LENGTH(sizeof(struct nlmsgerr))) {
        int err = ((const struct nlmsgerr *)NLMSG_DATA(&b.h))->error;
        if (err == -ENETUNREACH || err == -EHOSTUNREACH) r.state = PEER_DOWN;
    } else if (b.h.nlmsg_type == RTM_NEWROUTE && b.h.nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
        const struct rtmsg *rt = NLMSG_DATA(&b.h);
        int len = RTM_PAYLOAD(&b.h);
        if (rt->rtm_type == RTN_UNREACHABLE || rt->rtm_type == RTN_BLACKHOLE || rt->rtm_type == RTN_PROHIBIT)
            r.state = PEER_DOWN;
        else if (rt->rtm_type == RTN_LOCAL || rt->rtm_type == RTN_UNICAST)
            for (struct rtattr *a = RTM_RTA(rt); RTA_OK(a, len); a = RTA_NEXT(a, len))
                if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) == sizeof(r.ifindex)) {
                    memcpy(&r.ifindex, RTA_DATA(a), sizeof(r.ifindex));
                    if (r.ifindex > 0) r.state = peer_if_state(r.ifindex);
                    break;
                }
    }
    return r;
}

/* A working alternative route may have taken over. Confirm it at the
 * protocol layer instead of declaring the peer dead just on the old link. */
static inline int peer_transition(struct peer_path old, struct peer_path cur, int old_if_state) {
    if (old.state != PEER_UP) return PEER_UNKNOWN;
    if (cur.state == PEER_DOWN) return PEER_DOWN;
    if (cur.state == PEER_UP && old.ifindex != cur.ifindex && old_if_state == PEER_DOWN)
        return PEER_MOVED;
    return PEER_UNKNOWN;
}

/* Don't turn an unrelated notification about the fallback default route
 * into a restoration event while the disproved route is still the same. */
static inline int peer_restored(struct peer_path old, struct peer_path cur) {
    return old.state == PEER_DOWN && cur.state == PEER_UP &&
           (!old.ifindex || old.ifindex == cur.ifindex || peer_if_state(old.ifindex) == PEER_UP);
}

/* Literal, marked TCP to the peer, not the HTTP target. An error creating
 * or marking the socket is unknown, not a network failure. */
static inline int peer_tcp(const char *host, unsigned port, uint32_t mark) {
    union { struct sockaddr sa; struct sockaddr_in v4; struct sockaddr_in6 v6; } a = {0};
    socklen_t len;
    if (inet_pton(AF_INET, host, &a.v4.sin_addr) == 1) {
        a.v4.sin_family = AF_INET; a.v4.sin_port = htons(port); len = sizeof(a.v4);
    } else if (inet_pton(AF_INET6, host, &a.v6.sin6_addr) == 1) {
        a.v6.sin6_family = AF_INET6; a.v6.sin6_port = htons(port); len = sizeof(a.v6);
    } else return PEER_UNKNOWN;
    int fd = socket(a.sa.sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return PEER_UNKNOWN;
    int state = PEER_UNKNOWN, err;
    if (steer_sock_mark(fd, mark) == 0) {
        err = connect(fd, &a.sa, len) == 0 ? 0 : errno;
        if (err == EINPROGRESS) {
            struct pollfd p = { .fd = fd, .events = POLLOUT };
            int rc = poll(&p, 1, 1000);
            len = sizeof(err);
            if (!rc) err = ETIMEDOUT;
            else if (rc < 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) != 0) err = EIO;
        }
        if (!err) state = PEER_UP;
        else if (err == ETIMEDOUT || err == ECONNREFUSED || err == ENETUNREACH || err == EHOSTUNREACH)
            state = PEER_DOWN;
    }
    close(fd);
    return state;
}

struct peer_watch { int fd, wake; void (*check)(int network_event); };

static inline void peer_watch_kick(const struct peer_watch *w) {
    uint64_t one = 1;
    if (w->wake >= 0) { ssize_t n = write(w->wake, &one, sizeof(one)); (void)n; }
}

static inline void *peer_watch_loop(void *arg) {
    const struct peer_watch *w = arg;
    w->check(0);
    for (;;) {
        struct pollfd p[] = {{.fd = w->fd, .events = POLLIN}, {.fd = w->wake, .events = POLLIN}};
        if (poll(p, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (p[0].revents & (POLLHUP | POLLNVAL)) break;
        int changed = !!(p[0].revents & (POLLIN | POLLERR));
        if (changed) {
            char data[8192];
            /* Coalesce a burst, but bound work if routes are constantly changing. */
            for (int i = 0; i < 16; i++) if (recv(w->fd, data, sizeof(data), 0) < 0) break;
        }
        if (p[1].revents & POLLIN) { uint64_t v; ssize_t n = read(w->wake, &v, sizeof(v)); (void)n; }
        w->check(changed);
    }
    return NULL;
}

static inline void peer_watch_start(struct peer_watch *w, void (*check)(int)) {
    w->check = check;
    w->fd = peer_nl(RTMGRP_LINK | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE |
                    RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR);
    if (w->fd < 0) return;
    w->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (w->wake >= 0) {
        pthread_t t;
        pthread_attr_t a;
        pthread_attr_init(&a);
        pthread_attr_setstacksize(&a, thread_stack(512 * 1024));
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        int rc = pthread_create(&t, &a, peer_watch_loop, w);
        pthread_attr_destroy(&a);
        if (!rc) return;
        close(w->wake);
        w->wake = -1;
    }
    close(w->fd);
    w->fd = -1;
}
#endif
