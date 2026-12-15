/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "socks_udp.h"
#include "buffers.h"
#include "loop.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

struct target;
struct io {
    struct target *target;
    struct steer_pv1_buffer *buffer;
    struct steer_pv1_operation_ref op;
    uint32_t bytes, error;
    int done;
};
struct target {
    struct steer_lab_socks_udp *udp;
    struct s5_address destination, peer;
    struct steer_pv1_datagram_ref origin;
    struct steer_pv1_operation_ref opening;
    struct io send, recv;
    uint32_t open_error, queued;
    int opened, closing;
};
struct steer_lab_socks_udp {
    struct steer_lab_socks_udp_options opts;
    struct steer_pv1_datagram_association_ref route;
    struct target targets[STEER_LAB_SOCKS_TARGETS];
    struct s5_address client_ip;
    struct sockaddr_storage client;
    socklen_t client_len;
    int fd, control, watching, closing;
    int64_t expires;
};
static void activity(struct steer_lab_socks_udp *a) { a->expires = loop_now_ms() + a->opts.idle_ms; }
long steer_lab_socks_udp_remaining(const struct steer_lab_socks_udp *a) { return (long)(a->expires - loop_now_ms()); }
static int active(struct steer_lab_socks_udp *a)
{
    if (a->closing || steer_lab_socks_udp_remaining(a) <= 0) return 0;
    /* The stream API owns the control read; peek checks FIN before accepting a
     * packet even if the two sockets are ready in the same event-loop batch. */
    uint8_t c;
    ssize_t n = recv(a->control,&c,1,MSG_DONTWAIT|MSG_PEEK);
    return n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR);
}
static void wake(struct steer_lab_socks_udp *a) { loop_timer_set(a->opts.work,0); }
static void close_target(struct target *t)
{
    if (t->closing) return;
    t->closing = 1;
    if (t->opening.handle && !t->opened) t->opening.api->cancel(t->opening.handle);
    if (t->origin.handle) t->origin.api->close(t->origin.handle);
}
void steer_lab_socks_udp_close(struct steer_lab_socks_udp *a)
{
    if (!a || a->closing) return;
    a->closing = 1;
    if (a->watching) loop_fd_del(a->opts.loop,a->fd);
    close(a->fd); a->fd = -1;
    a->route.api->close(a->route.handle);
    for (unsigned i=0;i<STEER_LAB_SOCKS_TARGETS;i++) if (a->targets[i].udp) close_target(&a->targets[i]);
    wake(a);
}
static void on_io(void *user, struct steer_pv1_error e, struct steer_pv1_buffer *buffer, uint32_t bytes)
{
    struct io *io = user;
    io->buffer = buffer; io->error = e.code; io->bytes = bytes; io->done = 1;
    wake(io->target->udp);
}
static void on_open(void *user, struct steer_pv1_error e, struct steer_pv1_datagram_ref ref,
    const struct steer_pv1_endpoint *bound, const struct steer_pv1_endpoint *peer)
{
    struct target *t = user;
    (void)bound;
    t->origin = ref; t->open_error = e.code; t->opened = 1;
    if (peer) t->peer = socks_address(peer);
    if (t->closing && ref.handle) ref.api->close(ref.handle);
    wake(t->udp);
}
static void count_drop(struct steer_lab_socks_udp *a,uint32_t code)
{
    if (code == STEER_PV1_POLICY_DENIED) a->opts.drops->policy++;
    else if (code == STEER_PV1_INVALID) a->opts.drops->invalid++;
    else a->opts.drops->busy++;
}
static uint64_t after_ms(unsigned ms) { return ((uint64_t)loop_now_ms()+ms)*1000000ull; }
static int send_target(struct target *t)
{
    struct steer_pv1_async_start a = t->origin.api->send(t->origin.handle,t->send.buffer,0,t->queued,
        after_ms(5000),on_io,&t->send);
    if (a.disposition != STEER_PV1_PENDING) { count_drop(t->udp,a.error.code); close_target(t); return 0; }
    t->send.op = a.operation; t->send.buffer = NULL;
    return 1;
}
static void receive_target(struct target *t)
{
    struct steer_pv1_async_start a = t->origin.api->receive(t->origin.handle,t->recv.buffer,0,
        STEER_LAB_SOCKS_UDP_PAYLOAD,after_ms(30000),on_io,&t->recv);
    if (a.disposition != STEER_PV1_PENDING) { count_drop(t->udp,a.error.code); close_target(t); return; }
    t->recv.op = a.operation; t->recv.buffer = NULL;
}
static void response(struct target *t)
{
    struct steer_lab_socks_udp *a = t->udp;
    struct steer_pv1_mut_span payload;
    uint8_t header[STEER_LAB_SOCKS_HEADER_MAX];
    size_t n;
    if (s5_udp_encode(header,sizeof(header),&t->peer,NULL,0,&n) != S5_UDP_OK ||
        steer_draft_buffers_api()->writable(a->opts.buffers,t->recv.buffer,&payload).code) return;
    struct iovec vec[] = {{header,n},{payload.data,t->recv.bytes}};
    struct msghdr m = {.msg_name=&a->client,.msg_namelen=a->client_len,.msg_iov=vec,.msg_iovlen=2};
    if (sendmsg(a->fd,&m,MSG_DONTWAIT|MSG_NOSIGNAL) == (ssize_t)(n+t->recv.bytes)) activity(a);
    else a->opts.drops->busy++;
}
static void release_io(struct io *io)
{
    io->op.api->release(io->op.handle);
    io->op = (struct steer_pv1_operation_ref){0}; io->done = 0;
}
void steer_lab_socks_udp_advance(struct steer_lab_socks_udp **ptr)
{
    struct steer_lab_socks_udp *a = *ptr;
    if (!a) return;
    const struct steer_pv1_buffer_api *ba = steer_draft_buffers_api();
    int live = 0;
    for (unsigned i=0;i<STEER_LAB_SOCKS_TARGETS;i++) {
        struct target *t = &a->targets[i];
        if (!t->udp) continue;
        if (t->opened) {
            t->opening.api->release(t->opening.handle);
            t->opening = (struct steer_pv1_operation_ref){0}; t->opened=0;
            if (t->open_error) { count_drop(a,t->open_error); close_target(t); }
            if (!t->closing && active(a) && send_target(t)) {
                if (ba->allocate(a->opts.buffers,STEER_LAB_SOCKS_UDP_PAYLOAD,&t->recv.buffer).code) {
                    a->opts.drops->busy++; close_target(t);
                } else receive_target(t);
            } else close_target(t);
        }
        if (t->send.done) {
            release_io(&t->send);
            if (!t->closing && t->send.error) close_target(t);
        }
        if (t->recv.done) {
            release_io(&t->recv);
            if (!t->closing && active(a)) {
                if (!t->recv.error) { response(t); receive_target(t); }
                else if (t->recv.error == STEER_PV1_RESOURCE_EXHAUSTED) {
                    a->opts.drops->oversized++; receive_target(t);
                } else close_target(t);
            } else close_target(t);
        }
        if (t->closing && !t->opening.handle && !t->send.op.handle && !t->recv.op.handle) {
            if (t->origin.handle && t->origin.api->release(t->origin.handle).code) { live=1; continue; }
            if (t->send.buffer) ba->release(a->opts.buffers,t->send.buffer);
            if (t->recv.buffer) ba->release(a->opts.buffers,t->recv.buffer);
            memset(t,0,sizeof(*t));
        } else live=1;
    }
    if (!live && a->closing && !a->route.api->release(a->route.handle).code) {
        --*a->opts.live; free(a); *ptr=NULL;
    }
}
static int same_ip(const struct s5_address *a,const struct s5_address *b)
{
    return a->type==b->type && a->length==b->length && !memcmp(a->bytes,b->bytes,a->length);
}
static void queue_packet(struct steer_lab_socks_udp *a,const struct s5_address *dest,const uint8_t *p,uint32_t n)
{
    struct target *t=NULL,*free_slot=NULL;
    for (unsigned i=0;i<STEER_LAB_SOCKS_TARGETS;i++) {
        struct target *entry=&a->targets[i];
        if (!entry->udp) { if (!free_slot) free_slot=entry; }
        else if (entry->destination.port==dest->port && same_ip(&entry->destination,dest)) { t=entry; break; }
    }
    if (t && (t->closing || t->opening.handle || t->send.op.handle)) { a->opts.drops->busy++; return; }
    if (!t) {
        if (!free_slot) { a->opts.drops->busy++; return; }
        t=free_slot;
        struct steer_pv1_endpoint target = socks_endpoint(dest);
        struct steer_pv1_async_start open = a->route.api->open_target(a->route.handle,&target,after_ms(5000),on_open,t);
        if (open.disposition != STEER_PV1_PENDING) { count_drop(a,open.error.code); return; }
        t->opening = open.operation; t->destination = *dest; t->udp = a;
        t->send.target = t->recv.target = t;
    }
    const struct steer_pv1_buffer_api *ba = steer_draft_buffers_api();
    struct steer_pv1_mut_span view;
    if ((!t->send.buffer && ba->allocate(a->opts.buffers,STEER_LAB_SOCKS_UDP_PAYLOAD,&t->send.buffer).code) ||
        ba->writable(a->opts.buffers,t->send.buffer,&view).code) {
        a->opts.drops->busy++; close_target(t); wake(a); return;
    }
    memcpy(view.data,p,n); t->queued=n;
    if (t->opening.handle || send_target(t)) activity(a);
    else wake(a);
}
static void ready(struct loop *l,int fd,uint32_t events,void *arg)
{
    (void)l; (void)events;
    struct steer_lab_socks_udp *a=arg;
    if (!active(a)) return;
    for (unsigned i=0;i<16;i++) {
        uint8_t packet[STEER_LAB_SOCKS_UDP_WIRE];
        struct sockaddr_storage source;
        socklen_t len=sizeof(source);
        ssize_t n=recvfrom(fd,packet,sizeof(packet),MSG_DONTWAIT|MSG_TRUNC,(struct sockaddr *)&source,&len);
        if (n<0) return;
        struct s5_address src=socks_sockaddr(&source), dest;
        if (!same_ip(&src,&a->client_ip) || (a->client_ip.port && src.port!=a->client_ip.port)) {
            a->opts.drops->invalid++; continue;
        }
        if ((size_t)n>sizeof(packet)) { a->opts.drops->oversized++; continue; }
        const uint8_t *data; size_t payload;
        enum s5_udp_status result=s5_udp_parse(packet,(size_t)n,&dest,&data,&payload);
        if (result==S5_UDP_FRAGMENT) { a->opts.drops->fragments++; continue; }
        if (result!=S5_UDP_OK) { a->opts.drops->invalid++; continue; }
        if (payload>STEER_LAB_SOCKS_UDP_PAYLOAD) { a->opts.drops->oversized++; continue; }
        if (!a->client_len) { a->client_ip.port=src.port; a->client=source; a->client_len=len; }
        queue_packet(a,&dest,data,(uint32_t)payload);
    }
}
int steer_lab_socks_udp_activate(struct steer_lab_socks_udp *a)
{
    if (loop_fd_add(a->opts.loop,a->fd,EPOLLIN,ready,a)) return 0;
    a->watching=1; activity(a); return 1;
}
uint8_t steer_lab_socks_udp_create(const struct steer_lab_socks_udp_options *opts,
    const struct steer_pv1_flow_metadata *flow,int tcp_fd,const struct s5_address *hint,
    struct s5_address *bound,struct steer_lab_socks_udp **out)
{
    *out=NULL;
    if (*opts->live>=STEER_LAB_SOCKS_ASSOCIATIONS) { opts->drops->busy++; return 1; }
    struct s5_address source=socks_address(&flow->source);
    const uint8_t zero[16]={0};
    if (!((hint->type==1 && hint->length==4) || (hint->type==4 && hint->length==16))) return 8;
    if (memcmp(hint->bytes,zero,hint->length) && !same_ip(hint,&source)) return 2;
    source.port=hint->port;
    struct sockaddr_storage address;
    socklen_t length=sizeof(address);
    if (getsockname(tcp_fd,(struct sockaddr *)&address,&length)) return 1;
    *bound=socks_sockaddr(&address); bound->port=0;
    if (!(length=socks_numeric(bound,&address))) return 8;
    int fd=socket(address.ss_family,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);
    if (fd<0) return 1;
    if (bind(fd,(struct sockaddr *)&address,length) || getsockname(fd,(struct sockaddr *)&address,&length)) {
        close(fd); return 1;
    }
    struct steer_lab_socks_udp *a=calloc(1,sizeof(*a));
    if (!a) { close(fd); return 1; }
    if (steer_draft_datagram_router_api()->create(opts->router,flow,&a->route).code) { close(fd); free(a); return 1; }
    *bound=socks_sockaddr(&address); a->fd=fd; a->control=tcp_fd;
    a->opts=*opts; a->client_ip=source; ++*opts->live; *out=a;
    return 0;
}
