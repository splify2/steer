/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "socks_upstream.h"
#include "datagram.h"
#include "flow_metadata.h"
#include "loop.h"
#include "socks5/outbound.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <time.h>
#include <unistd.h>

enum step { CONNECTING, SEND_METHOD, READ_METHOD, SEND_AUTH, READ_AUTH,
    SEND_REQUEST, READ_REPLY, COMPLETE };
struct opening {
    struct steer_lab_socks_upstream *owner;
    struct steer_draft_binding_lease *lease;
    struct loop_timer *timer;
    struct steer_draft_flow_owned flow;
    steer_pv1_datagram_open_done datagram_done;
    void *user;
    struct s5_address bound;
    uint64_t deadline;
    uint32_t error;
    int fd, watching, completed;
    enum step step;
    size_t pos, need;
    uint8_t bytes[513];
};
static struct steer_pv1_error error(uint32_t code) { return (struct steer_pv1_error){code,0}; }
static uint64_t now_ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return UINT64_MAX;
    return (uint64_t)t.tv_sec * 1000000000u + (uint64_t)t.tv_nsec;
}
static void erase(uint8_t *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}
static void unwatch(struct opening *o)
{
    if (o->watching) loop_fd_del(o->owner->loop, o->fd);
    o->watching = 0;
}
static void finish(struct opening *o, uint32_t code)
{
    if (o->step == COMPLETE) return;
    o->step = COMPLETE; o->error = code;
    erase(o->bytes, sizeof(o->bytes));
    unwatch(o);
    if (code && o->fd >= 0) { close(o->fd); o->fd = -1; }
    loop_timer_set(o->timer, 0);
}
static void set_step(struct opening *o, enum step step, size_t need)
{
    o->step = step; o->need = need; o->pos = 0;
}
static void request(struct opening *o)
{
    /* The UDP socket has not sent yet: an unspecified client endpoint lets
     * the upstream bind it to the first datagram from this TCP peer. */
    size_t n = o->owner->server.type == 1 ? 10 : 22;
    memset(o->bytes, 0, n);
    o->bytes[0] = 5; o->bytes[1] = 3; o->bytes[3] = o->owner->server.type;
    set_step(o, SEND_REQUEST, n);
}
static void ready(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct opening *o = arg;
    (void)events;
    if (now_ns() >= o->deadline) { finish(o, STEER_PV1_TIMEOUT); return; }
    if (o->step == CONNECTING) {
        int e; socklen_t len = sizeof(e);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &len) || e) { finish(o, STEER_PV1_IO); return; }
        o->bytes[0] = 5; o->bytes[1] = 1; o->bytes[2] = o->owner->user ? 2 : 0;
        set_step(o, SEND_METHOD, 3);
    }
    /* Bounded handshake, reads consume exactly their frame (including a
     * fragmented address); early upstream TCP application data stays in fd. */
    while (o->step != COMPLETE) {
        int writing = o->step == SEND_METHOD || o->step == SEND_AUTH || o->step == SEND_REQUEST;
        ssize_t n = writing ? send(fd, o->bytes + o->pos, o->need - o->pos, MSG_NOSIGNAL) :
            recv(fd, o->bytes + o->pos, o->need - o->pos, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
                if (loop_fd_mod(l, fd, writing ? EPOLLOUT : EPOLLIN)) finish(o, STEER_PV1_IO);
            } else finish(o, STEER_PV1_IO);
            return;
        }
        o->pos += (size_t)n;
        if (o->pos != o->need) continue;
        switch (o->step) {
        case SEND_METHOD: set_step(o, READ_METHOD, 2); break;
        case READ_METHOD:
            if (o->bytes[0] != 5) { finish(o, STEER_PV1_PROTOCOL); break; }
            if (o->bytes[1] != (o->owner->user ? 2 : 0)) { finish(o, STEER_PV1_AUTH_FAILED); break; }
            if (!o->owner->user) { request(o); break; }
            size_t un = strlen(o->owner->user), pn = strlen(o->owner->password);
            size_t size = s5_out_userpass((const uint8_t *)o->owner->user, un,
                (const uint8_t *)o->owner->password, pn, o->bytes, sizeof(o->bytes));
            if (!size) { finish(o, STEER_PV1_INVALID); break; }
            set_step(o, SEND_AUTH, size);
            break;
        case SEND_AUTH:
            erase(o->bytes, o->pos); set_step(o, READ_AUTH, 2); break;
        case READ_AUTH:
            if (o->bytes[0] != 1) finish(o, STEER_PV1_PROTOCOL);
            else if (o->bytes[1]) finish(o, STEER_PV1_AUTH_FAILED);
            else request(o);
            break;
        case SEND_REQUEST: set_step(o, READ_REPLY, 4); break;
        case READ_REPLY:
            if (o->bytes[0] != 5 || o->bytes[2] || o->bytes[1] > 8) { finish(o, STEER_PV1_PROTOCOL); break; }
            if (o->bytes[1]) {
                finish(o, o->bytes[1] == 2 ? STEER_PV1_POLICY_DENIED : STEER_PV1_IO);
                break;
            }
            if (o->pos == 4) {
                if (o->bytes[3] == 1) o->need = 10;
                else if (o->bytes[3] == 4) o->need = 22;
                else finish(o, STEER_PV1_UNSUPPORTED); /* numeric relay only */
            } else {
                o->bound.type = o->bytes[3];
                o->bound.length = (uint8_t)(o->pos - 6);
                memcpy(o->bound.bytes, o->bytes + 4, o->bound.length);
                o->bound.port = (uint16_t)(o->bytes[o->pos-2] * 256u + o->bytes[o->pos-1]);
                finish(o, STEER_PV1_OK);
            }
            break;
        default: break;
        }
    }
}
static struct steer_pv1_error udp_result(struct opening *o, struct steer_pv1_datagram_ref *out)
{
    struct s5_address relay = o->bound;
    struct sockaddr_storage addr;
    if (!relay.port) return error(STEER_PV1_PROTOCOL);
    /* Some upstreams return an unspecified BND.ADDR. Only then substitute
     * the configured TCP peer, preserving the relay port. */
    const uint8_t zero[16] = {0};
    if ((relay.type == 1 || relay.type == 4) && !memcmp(relay.bytes, zero, relay.length)) {
        relay = o->owner->server; relay.port = o->bound.port;
    }
    socklen_t len = socks_numeric(&relay, &addr);
    if (!len) return error(STEER_PV1_UNSUPPORTED); /* relay endpoint, not requested target */
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    if (getsockname(o->fd, (struct sockaddr *)&local, &local_len)) return error(STEER_PV1_IO);
    struct s5_address client = socks_sockaddr(&local);
    client.port = 0;
    local_len = socks_numeric(&client, &local);
    if (!local_len) return error(STEER_PV1_UNSUPPORTED);
    int fd = socket(addr.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return error(STEER_PV1_IO);
    struct steer_pv1_error e = error(STEER_PV1_IO);
    /* Where the relay and control have the same family, send from the exact
     * control source IP, not a separately selected local interface. */
    if ((local.ss_family != addr.ss_family || !bind(fd, (struct sockaddr *)&local, local_len)) &&
        !connect(fd, (struct sockaddr *)&addr, len)) {
        struct s5_address target = socks_address(&o->flow.value.destination);
        e = steer_draft_datagram_adopt_socks(o->owner->datagrams, fd, o->fd, &target, o->owner->drops, out);
    }
    if (e.code) close(fd);
    else o->fd = -1;
    return e;
}
static void timer(struct loop *l, struct loop_timer *t, void *arg)
{
    struct opening *o = arg;
    (void)l; (void)t;
    uint64_t now = now_ns();
    if (o->step != COMPLETE) {
        if (now >= o->deadline) finish(o, STEER_PV1_TIMEOUT);
        else loop_timer_set(o->timer, (long)((o->deadline - now + 999999u) / 1000000u));
        return;
    }
    struct steer_pv1_error e = error(o->error);
    if (!e.code && now >= o->deadline) e = error(STEER_PV1_TIMEOUT);
    struct steer_pv1_datagram_ref ref = {0};
    if (!e.code) e = udp_result(o, &ref);
    if (!e.code && now_ns() >= o->deadline) {
        ref.api->close(ref.handle); (void)ref.api->release(ref.handle);
        ref = (struct steer_pv1_datagram_ref){0}; e = error(STEER_PV1_TIMEOUT);
    }
    if (o->fd >= 0) { close(o->fd); o->fd = -1; }
    o->datagram_done(o->user, e, ref, NULL, e.code ? NULL : &o->flow.value.destination);
    o->completed = 1;
}
static void STEER_PV1_CALL cancel(struct steer_pv1_operation *opaque)
{
    finish((struct opening *)opaque, STEER_PV1_CANCELLED);
}
static void STEER_PV1_CALL release(struct steer_pv1_operation *opaque)
{
    struct opening *o = (struct opening *)opaque;
    if (!o->completed) return;
    loop_timer_free(o->timer);
    (void)steer_draft_binding_unpin(o->lease);
    free(o);
}
static const struct steer_pv1_operation_api operations = {
    sizeof(operations), STEER_PV1_DRAFT_LAYOUT, cancel, release
};
static struct steer_pv1_async_start STEER_PV1_CALL open_udp(void *context,
    const struct steer_pv1_flow_metadata *flow, uint64_t deadline,
    steer_pv1_datagram_open_done datagram, void *user)
{
    struct steer_lab_socks_upstream *b = context;
    uint32_t cls = STEER_PV1_FLOW_DATAGRAM;
    struct steer_pv1_async_start a = {STEER_PV1_REJECTED,{STEER_PV1_INVALID,0},{NULL,NULL}};
    uint64_t now = now_ns();
    if (!b || !datagram || deadline <= now || deadline - now > 5000000000ull) return a;
    a.error = steer_draft_flow_validate(flow, cls);
    if (a.error.code) return a;
    struct steer_draft_binding_lease *lease = b->udp_lease;
    a.error = steer_draft_binding_admit(lease, flow->generation, cls);
    if (a.error.code) return a;
    struct opening *o = calloc(1, sizeof(*o));
    if (!o) { (void)steer_draft_binding_unpin(lease); a.error = error(STEER_PV1_RESOURCE_EXHAUSTED); return a; }
    o->lease = lease; o->owner = b; o->fd = -1; o->deadline = deadline;
    o->datagram_done = datagram; o->user = user;
    a.error = steer_draft_flow_copy(&o->flow, flow, cls);
    if (a.error.code) goto fail;
    o->timer = loop_timer_new(b->loop, timer, o);
    if (!o->timer) { a.error = error(STEER_PV1_RESOURCE_EXHAUSTED); goto fail; }
    struct sockaddr_storage addr;
    socklen_t len = socks_numeric(&b->server, &addr);
    o->fd = socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_TCP);
    if (o->fd < 0 || (connect(o->fd, (struct sockaddr *)&addr, len) && errno != EINPROGRESS) ||
        loop_fd_add(b->loop, o->fd, EPOLLOUT, ready, o)) {
        a.error = error(STEER_PV1_IO); goto fail;
    }
    o->watching = 1;
    loop_timer_set(o->timer, (long)((deadline - now + 999999u) / 1000000u));
    return (struct steer_pv1_async_start){STEER_PV1_PENDING,{STEER_PV1_OK,0},
        {(struct steer_pv1_operation *)o,&operations}};
fail:
    if (o->fd >= 0) close(o->fd);
    loop_timer_free(o->timer);
    free(o); (void)steer_draft_binding_unpin(lease);
    return a;
}
const struct steer_pv1_datagram_backend_api *steer_lab_socks_datagram_backend(void)
{
    static const struct steer_pv1_datagram_backend_api api = {sizeof(api), STEER_PV1_DRAFT_LAYOUT, open_udp};
    return &api;
}
