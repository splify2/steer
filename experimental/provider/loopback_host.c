/* SPDX-License-Identifier: GPL-3.0-only
 * Disposable Linux lab host. Not production Steer or a provider loader. */
#define _GNU_SOURCE
#include "stream.h"
#include "buffers.h"
#include "prototype_resources.h"
#include "loop.h"
#include "codec.h"
#include "vless/inbound.h"
#ifdef STEER_LAB_VLESS_D1
#include "vless/datagram.h"
#include "vless/mux.h"
#endif
#ifdef STEER_LAB_VLESS_TLS
#include "lab_tls.h"
#endif
#include "loopback_host.h"
#include "route_dial.h"
#include "route_stream.h"
#include "native_stream_backend.h"
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
#include "tls_stream_backend.h"
#define VERIFIED_CLIENTS 4u
#define VERIFIED_GENERATIONS 2u
#endif
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
#include "vless_stream_backend.h"
#include "vless/outbound.h"
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
#include "socks_stream_backend.h"
#endif
#include "policy_route.h"
#include "prototype_config.h"
#include "resolver.h"
#include "prototype_store.h"
#include "control_get.h"
#include "client_slots.h"
#include "client_ready.h"
#ifdef STEER_PROTOTYPE_WG_NETNS
#include "prototype_wg.h"
#include "prototype_linked_wg.h"
#include "nltransport.h"
#include "linked_inbound_participant.h"
#include "linked_inbound_recovery.h"
#include "kernel_wg_linux_guard.h"
#include "blake3.h"
#include <steer/draft/device_v1.h>
#endif
#ifdef STEER_MANAGEMENT
#include "management_job.h"
#include "jsonw.h"
#endif
#include "prototype_prepare.h"
#include "inbound_tls.h"
#ifdef STEER_LAB_SOCKS_B2
#include "socks_udp.h"
#include "socks_upstream.h"
#include "datagram.h"
#endif
#ifdef STEER_PROTOTYPE_HY2
#include "hy2_inbound.h"
#include "hy2_stream_backend.h"
#include "hy2_datagram_backend.h"
#include "hy2_tcp_client.h"
#include "datagram.h"
#include "datagram_routes.h"
#include "qcssl.h"
#endif
#ifdef STEER_PROTOTYPE_SOCKS_UDP
#include "socks_datagram.h"
#include "socks_udp_backend.h"
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <pthread.h>
#include <limits.h>
#include <sys/eventfd.h>
#include <sys/resource.h>

#if defined(STEER_PROTOTYPE_WG_NETNS) && defined(STEER_PROTOTYPE_HY2)
#define FULL_TCP_BUDGETS
#endif
#define CLIENTS 32
#define VLESS_LARGE_CLIENTS 96 /* exclusive Full named VLESS TCP profile */
#define CAPACITY 16384
#define DIRECT_CHUNK 4096 /* expanded direct: one in-flight slice per direction */
#define TCP_FD_RESERVE 128 /* control, listeners, generations and transient opens */
#ifdef FULL_TCP_BUDGETS
_Static_assert(STEER_HY2_MAX_TCP_FLOWS == CLIENTS, "HY2 must fit the shared relay slots");
#endif
#define GENERATIONS 8
#define LISTENERS 32 /* 16 published plus 16 transactionally prepared */
#define HY2_DRAIN_MS 30000u /* host-owned monotonic retirement policy */
#ifndef STEER_PROTOTYPE_HY2_OUTBOUND_DRAIN_MS
#define STEER_PROTOTYPE_HY2_OUTBOUND_DRAIN_MS 30000u
#endif
#define CONTROLS 8
#define CONTROL_INPUT (STEER_PROTOTYPE_CONFIG_MAX_BYTES + 128u)
#define CONTROL_OUTPUT (STEER_PROTOTYPE_CONFIG_MAX_BYTES + 2048u)
struct host;
struct prepared;
struct steer_prototype_prepared_input;
struct store_writer {
    struct host *host;
    pthread_t thread;
    pthread_mutex_t lock;
    pthread_cond_t changed;
    int wake, initialized, started, stopping, queued, done;
    struct prepared *prepared;
    struct steer_prototype_store_result result;
};
struct control {
    struct host *host;
    struct loop_timer *deadline;
    int fd, writing, operation, parsed, waiting_store,waiting_prepare;
    uint64_t serial,deadline_ms;
    uint64_t expected;
    size_t used, header_length, body_length, sent, output_length;
    char input[CONTROL_INPUT], output[CONTROL_OUTPUT];
};
/* One source-linked SOCKS instance per listener slot and generation. Listener
 * sockets may survive publication; their protocol instances never do. Auth
 * secrets remain host-owned process environment strings, as before. */
struct socks_instance {
    uint64_t generation;
    char inbound[65], principal[65];
    const char *user, *password;
    size_t user_length, password_length;
    int admitting;
    int udp_associate;
};
struct generation {
#ifdef STEER_LAB_VLESS_TLS
    struct steer_lab_tls_server *tls_server;
#endif
    struct steer_draft_routes *routes;
    struct steer_draft_stream_routes *streams;
    struct steer_draft_native_stream_backend *native;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    struct steer_draft_tls_stream_backend *verified;
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
    struct steer_draft_native_stream_backend *wg_native;
    struct steer_draft_wg_stream *wg_stream;
    int wg_staged; /* including staging failures with a possible journal record */
#endif
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
    struct steer_draft_vless_stream_backend *vless[STEER_POLICY_STREAM_BINDINGS_MAX];
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
    struct steer_draft_socks_stream_backend *socks_out[STEER_POLICY_STREAM_BINDINGS_MAX];
#endif
    unsigned prepared_outbounds;
#ifdef STEER_PROTOTYPE_HY2
    struct steer_hy2_stream_backend *hy2_out[STEER_POLICY_STREAM_BINDINGS_MAX];
    struct steer_hy2_datagram_backend *hy2_udp_out[STEER_POLICY_STREAM_BINDINGS_MAX];
#ifdef STEER_PROTOTYPE_SOCKS_UDP
    struct steer_socks_udp_backend *socks_udp_out[STEER_POLICY_STREAM_BINDINGS_MAX];
#endif
    uint32_t udp_index[STEER_POLICY_STREAM_BINDINGS_MAX];
#endif
#ifdef STEER_LAB_SOCKS_B2
    struct steer_lab_socks_upstream upstream;
    int upstream_retired, upstream_finalized;
#endif
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_SOCKS_B2)
    struct steer_draft_datagram_runtime *datagram_native;
    struct steer_draft_datagram_router *datagrams;
    struct steer_draft_binding_lease *datagram_binding;
    int datagram_retired,datagram_finalized;
#endif
    struct host *host;
    struct steer_policy *policy;
    struct steer_prototype_config *config;
    char *document;
    size_t document_length;
    uint64_t number;
    unsigned references, socks_sessions;
    int preparing;
    struct socks_instance socks[LISTENERS];
};
struct listener_identity {
    int vless;
    char id[65], principal[65];
    const char *user, *password;
    size_t user_length, password_length;
    uint8_t uuid[16];
    const char *token;size_t token_length;
    uint8_t certificate_hash[32],private_key_hash[32]; /* never exposed in status/logs */
};
struct listener {
    struct host *host;
    int fd;
    int active;
    struct steer_prototype_listener spec;
    struct listener_identity identity;
#ifdef STEER_PROTOTYPE_HY2
    struct steer_draft_hy2 *hy2;
    uint64_t admission_epoch,drain_deadline;
    int retiring;
#endif
};
enum phase { HANDSHAKE, REPLY, DIALING, RELAY, CLOSING, UDP_CONTROL, VL_PACKETS, VL_MUX };
struct client;
struct direction {
    struct client *client;
    struct steer_pv1_buffer *buffer;
    struct steer_pv1_async_start operation;
    uint32_t offset, length, bytes, error;
    int pending, completed, writing, eof, finishing, finished;
};
struct host {
#ifdef STEER_MANAGEMENT
    struct { unsigned ttl,rcode,ipv6; uint64_t revision; } dns_history[16];
    unsigned dns_next,dns_count;
#endif
#ifdef STEER_LAB_VLESS_D1
    uint8_t next_uuid[16];
#endif
    struct loop *loop;
    struct steer_pv1_host *buffers;
    const struct steer_pv1_buffer_api *buffer_api;
    struct steer_draft_stream_runtime *runtime;
    struct steer_draft_backend_runtime *backend_runtime;
    struct steer_draft_resolver *resolver;
    struct steer_prototype_store *store;
#ifdef STEER_PROTOTYPE_WG_NETNS
    struct steer_prototype_wg *wg;
    struct steer_prototype_linked_wg *linked_wg;
    uint64_t wg_next;
    int wg_fenced,wg_retire_error;
    int inbound_runtime,inbound_shutdown_error,inbound_removed;
    struct steer_draft_wg_linux_guard inbound_guard;
    struct steer_linked_inbound inbound;
#ifdef STEER_PROTOTYPE_INBOUND_FAULT
    struct steer_draft_wg_backend inbound_fault_backend;
#endif
#endif
    struct store_writer writer;
    struct steer_prototype_prepare *preparer;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    struct steer_draft_host_worker *tls_worker;
    int tls_worker_stopping;
#endif
    struct steer_prototype_socks_vpn_allowlist socks_vpn;
#ifdef STEER_PROTOTYPE_HY2
    struct steer_draft_hy2_datagram_budget datagram_budget;
    unsigned hy2_tcp_limit;
#ifdef FULL_TCP_BUDGETS
    struct steer_draft_datagram_rx_pool socks_hy2_rx;
    struct steer_hy2_udp_budget named_hy2_udp;
#endif
#endif
#ifdef STEER_LAB_SOCKS_B2
    struct steer_lab_socks_upstream upstream;
    struct steer_lab_socks_drops socks_drops;
    unsigned socks_udp_live, socks_udp_idle_ms;
    int standalone_socks, socks_stats;
#endif
    int store_busy, durability_uncertain;
    int experimental_durable_split, split_fenced;
    char *selected_document;
    size_t selected_length;
    uint64_t selected_revision;
#ifdef STEER_PROTOTYPE_SPLIT_FAULT
    int test_fail_after_sync;
#endif
    struct generation generations[GENERATIONS], *current;
    struct listener listeners[LISTENERS];
    struct loop_timer *work;
    struct client *clients;
    struct steer_client_slots slots;
    struct steer_client_ready ready_clients;
    unsigned client_limit, chunk;
#ifdef FULL_TCP_BUDGETS
    int vless_only;
#endif
    int stopping;
    int control_fd;
    char control_path[sizeof(((struct sockaddr_un *)0)->sun_path)];
    struct control *controls;
    unsigned live;
    uint64_t next_admission_epoch;
};
static unsigned admission_limit(const struct host *h)
{
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->socks_vpn.named_vless_tls)return VERIFIED_CLIENTS;
#endif
    return h->client_limit;
}
static int expanded_vless(const struct host *h)
{
#ifdef FULL_TCP_BUDGETS
    return h->vless_only;
#else
    (void)h;
    return 0;
#endif
}
struct prepared {
    struct generation *generation;
    unsigned keep[LISTENERS], created[LISTENERS];
    int validation_only;
#ifdef STEER_PROTOTYPE_WG_NETNS
    int inbound_slot;
    struct steer_draft_wg_revision inbound_choice;
#endif
    struct control *control;
    uint64_t control_serial;
};
struct client {
    struct host *host;
    struct generation *generation;
#ifdef STEER_PROTOTYPE_WG_NETNS
    uint64_t wg_revision;
#endif
    struct socks_instance *socks; /* pins the instance and its parent generation */
    struct listener_identity identity;
    struct steer_pv1_stream_ref down, up;
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_VLESS_TLS)
    struct steer_pv1_stream *ingress; /* borrowed until down.close, not a cached fd */
#endif
    struct loop_timer *deadline;
    struct direction directions[2]; /* down->up, up->down */
#ifdef STEER_LAB_SOCKS_B2
    struct steer_lab_socks_udp *udp;
    int tcp_fd;
#endif
    struct s5_codec codec;
    struct vl_decoder vless;
#ifdef STEER_LAB_VLESS_D1
    struct lab_mux *mux;
    struct vl_datagrams packets;
    int packet_fd, packet_armed;
#endif
    struct steer_pv1_endpoint source;
    uint8_t source_bytes[16];
    struct steer_pv1_async_start route;
    struct s5_address bound;
    uint32_t route_error, dial_failure;
    enum phase phase, after_reply;
    uint32_t input_offset, input_length;
    int live, authenticated, route_pending, route_completed, release_failed;
#ifdef STEER_PROTOTYPE_SOCKS_UDP
    struct steer_socks_datagram *udp;
#endif
};
struct steer_lab_runtime {
    struct host host;
    struct client clients[CLIENTS];
};
static void advance(struct client *);
static void reap_generations(struct host *);
static void close_control(struct control *);
static void stop_writer(struct host *);
static void close_listener(struct host *,struct listener *);
#ifdef STEER_PROTOTYPE_HY2
static int reap_hy2_listeners(struct host *);
static void prepared_ready(void *,struct steer_prototype_prepared_input *);
#endif
/* All instance transitions run on the existing owning shard. Preparation is
 * resource-free; activating after commit cannot fail. */
static void prepare_socks(struct generation *g, unsigned slot,
                          const struct listener *listener)
{
    if (listener->spec.protocol != STEER_PROTOTYPE_SOCKS) return;
    struct socks_instance *instance = &g->socks[slot];
    const struct listener_identity *id = &listener->identity;
    instance->generation = g->number;
    strcpy(instance->inbound, id->id);
    strcpy(instance->principal, id->principal);
    instance->user = id->user; instance->user_length = id->user_length;
    instance->password = id->password; instance->password_length = id->password_length;
    for(unsigned i=0;g->config && i<g->config->listener_count;i++)
        if(!strcmp(g->config->listeners[i].id,id->id))
            instance->udp_associate=g->config->listeners[i].socks_udp_associate;
}
static void set_socks_admission(struct generation *g, int active)
{
    if (g) for (unsigned i = 0; i < LISTENERS; ++i)
        g->socks[i].admitting = active && g->socks[i].generation != 0;
}
/* Completion callbacks transfer ownership back but must return before advance
 * releases the operation. Only expanded TCP-only profiles use indexed readiness;
 * the original 32-slot pump also handles out-of-band UDP lifecycle events. */
static void wake_client(struct client *c)
{
    struct host *h = c->host;
    if (h->client_limit > CLIENTS) {
        int can_close = c->phase == CLOSING && !c->release_failed &&
            !c->route_pending && !c->directions[0].pending && !c->directions[1].pending;
        if (!can_close && !c->route_completed &&
            !c->directions[0].completed && !c->directions[1].completed) return;
        steer_client_ready_mark(&h->ready_clients, (unsigned)(c - h->clients));
    }
    loop_timer_set(h->work, 0);
}
#ifdef STEER_LAB_VLESS_D1
static void mux_destroy(struct client *);
#endif
static void close_client(struct client *c)
{
    if (!c->live || c->phase == CLOSING) return;
    c->phase = CLOSING;
#ifdef STEER_LAB_VLESS_D1
    mux_destroy(c);
    if (c->packet_armed) loop_fd_del(c->host->loop, c->packet_fd);
    if (c->packet_fd >= 0) close(c->packet_fd);
    c->packet_fd = -1;
#endif
#ifdef STEER_PROTOTYPE_SOCKS_UDP
    if(c->udp)steer_socks_datagram_stop(c->udp);
#endif
#ifdef STEER_LAB_SOCKS_B2
    steer_lab_socks_udp_close(c->udp);
#endif
    loop_timer_stop(c->deadline);
    if (c->route_pending) c->route.operation.api->cancel(c->route.operation.handle);
    if (c->down.handle) c->down.api->close(c->down.handle);
    if (c->up.handle) c->up.api->close(c->up.handle);
    wake_client(c);
}
static void deadline(struct loop *l, struct loop_timer *t, void *arg)
{
    (void)l; (void)t;
#ifdef STEER_LAB_SOCKS_B2
    struct client *c = arg;
    if (c->phase == UDP_CONTROL) {
        long remaining = steer_lab_socks_udp_remaining(c->udp);
        if (remaining > 0) { loop_timer_set(t, remaining); return; }
    }
#endif
    close_client(arg);
}
/* Map a named HY2 relay IO error to TCP reset, not a successful short EOF.
 * The actual guard/lease identifies the outbound even across Apply. Never
 * change socket close policy for handshake rejection, cancel or other routes. */
static void relay_error(struct client *c, uint32_t code, int upstream)
{
#ifdef STEER_PROTOTYPE_HY2
    if (c->phase == RELAY && upstream && code == STEER_PV1_IO) {
        for (unsigned i = 0; i < c->generation->prepared_outbounds; ++i) {
            if (steer_draft_stream_route_bound_to(c->up, steer_hy2_stream_binding(c->generation->hy2_out[i]))) {
                steer_draft_stream_reset_on_close(c->ingress);
                break;
            }
        }
    }
#else
    (void)code; (void)upstream;
#endif
    close_client(c);
}
static void done(void *arg, struct steer_pv1_error e,
                 struct steer_pv1_buffer *buffer, uint32_t bytes)
{
    struct direction *d = arg;
    /* The transferred reference returns at callback entry. Operation release
     * must wait until the streamservice has returned from this callback. */
    d->buffer = buffer; d->error = e.code; d->bytes = bytes;
    d->completed = 1;
    wake_client(d->client);
}
static void finish_done(void *arg, struct steer_pv1_error error)
{
    struct direction *d = arg;
    d->error = error.code; d->bytes = 0; d->completed = 1;
    wake_client(d->client);
}
static int submit(struct direction *d, struct steer_pv1_stream_ref stream,
                  int writing, uint32_t offset, uint32_t length)
{
    d->writing = writing; d->offset = offset; d->length = length;
    d->operation = writing ? stream.api->write(stream.handle, d->buffer, offset, length, done, d) :
                             stream.api->read(stream.handle, d->buffer, offset, length, done, d);
    if (d->operation.disposition != STEER_PV1_PENDING) {
        relay_error(d->client, d->operation.error.code, stream.handle == d->client->up.handle); return 0;
    }
    d->pending = 1;
    return 1;
}
static uint8_t *view(struct client *c, unsigned index)
{
    struct steer_pv1_mut_span span;
    if (c->host->buffer_api->writable(c->host->buffers, c->directions[index].buffer, &span).code) {
        close_client(c); return NULL;
    }
    return span.data;
}
static void reply(struct client *c, enum phase next)
{
    uint8_t *p = view(c, 1);
    if (!p) return;
    memcpy(p, c->codec.reply, c->codec.reply_length);
    c->after_reply = next; c->phase = REPLY;
    (void)submit(&c->directions[1], c->down, 1, 0, (uint32_t)c->codec.reply_length);
}
static void dial_reply(struct client *c, uint8_t code, const struct s5_address *bound)
{
    if (!c->socks) {
        if (code) { close_client(c); return; }
        c->codec.reply_length = vl_response_encode(c->codec.reply, sizeof(c->codec.reply));
        reply(c, RELAY);
    } else {
        /* Some layered protocols have no final-target BND.ADDR/BND.PORT. */
        const struct s5_address unspecified = {.type=1,.length=4};
        if (!s5_dial_result(&c->codec, code, !code && !bound ? &unspecified : bound)) {
            close_client(c); return;
        }
        reply(c, code ? CLOSING : RELAY);
    }
}
static int verify_uuid(void *arg, const uint8_t uuid[16])
{
    struct client *c = arg;
    c->authenticated = !memcmp(uuid, c->identity.uuid, sizeof(c->identity.uuid));
    return c->authenticated;
}
static int verify_socks(void *arg, const uint8_t *user, size_t un,
                        const uint8_t *password, size_t pn)
{
    struct client *c = arg;
    const struct socks_instance *identity = c->socks;
    /* Lab credentials only; no logging. Not an authentication database. */
    c->authenticated = un == identity->user_length && pn == identity->password_length &&
           !memcmp(user, identity->user, un) && !memcmp(password, identity->password, pn);
    return c->authenticated;
}
static void route_done(void *arg, struct steer_pv1_error error,
                       struct steer_pv1_stream_ref stream, const struct steer_pv1_endpoint *bound,
                       const struct steer_pv1_endpoint *peer,
                       const struct steer_pv1_stream_open_diagnostic *diagnostic)
{
    struct client *c = arg;
    (void)peer;
    c->route_error = error.code; c->dial_failure = diagnostic ? diagnostic->dial_failure : 0;
    c->route_completed = 1; c->up = stream;
    c->bound.type = 1; c->bound.length = 4; /* unspecified when origin has no numeric BND */
    if (bound && (bound->tag == STEER_PV1_ENDPOINT_IPV4 || bound->tag == STEER_PV1_ENDPOINT_IPV6)) {
        c->bound.type = bound->tag == STEER_PV1_ENDPOINT_IPV4 ? 1 : 4;
        c->bound.length = (uint8_t)bound->address.len; c->bound.port = bound->port;
        memcpy(c->bound.bytes, bound->address.data, bound->address.len);
    }
    if (c->phase == CLOSING && stream.handle) stream.api->close(stream.handle);
    wake_client(c);
}
static uint8_t route_reply_code(uint32_t error, uint32_t failure)
{
    if (!error) return 0;
    if (error == STEER_PV1_POLICY_DENIED) return 2;
    if (error == STEER_PV1_UNSUPPORTED) return 4; /* unresolved domain */
    if (error == STEER_PV1_TIMEOUT) return 6;
    if (failure == STEER_DRAFT_DIAL_REFUSED) return 5;
    if (failure == STEER_DRAFT_DIAL_NETWORK_UNREACHABLE) return 3;
    if (failure == STEER_DRAFT_DIAL_HOST_UNREACHABLE) return 4;
    return 1;
}
/* The source-linked inbound hands the SDK accepted-flow record to the shared
 * host router. Only the host selects/dials a backend; metadata is call-borrowed. */
static void accept_flow(struct client *c, const struct steer_pv1_flow_metadata *flow)
{
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(c->host->wg_fenced){dial_reply(c,2,NULL);return;}
    if(c->host->wg&&c->wg_revision!=steer_prototype_wg_revision(c->host->wg)){
        dial_reply(c,2,NULL);
        return;
    }
#endif
    c->phase = DIALING;
    loop_timer_set(c->deadline, 5000);
    c->route = steer_draft_stream_route_open(c->generation->streams, flow,
        ((uint64_t)loop_now_ms() + 5000u) * 1000000u, route_done, c);
    if (c->route.disposition == STEER_PV1_PENDING) c->route_pending = 1;
    else dial_reply(c, route_reply_code(c->route.error.code, 0), NULL);
}
static struct steer_pv1_flow_metadata client_flow(const struct client *c)
{
    struct steer_pv1_flow_metadata flow = {0};
    const char *inbound = c->socks ? c->socks->inbound : c->identity.id;
    const char *principal = c->socks ? c->socks->principal : c->identity.principal;
    flow.size = sizeof(flow); flow.version = STEER_PV1_DRAFT_LAYOUT;
    flow.generation = c->socks ? c->socks->generation : c->generation->number;
    flow.inbound_id.data = (const uint8_t *)inbound;
    flow.inbound_id.len = (uint32_t)strlen(inbound);
    if (c->authenticated) {
        flow.principal_id.data = (const uint8_t *)principal;
        flow.principal_id.len = (uint32_t)strlen(principal);
    }
    flow.source = c->source;
    return flow;
}
static void publish_flow(struct client *c, const struct s5_address *target)
{
    struct steer_pv1_flow_metadata flow = client_flow(c);
    flow.flow_class = STEER_PV1_FLOW_STREAM;
    flow.destination.size = sizeof(flow.destination);
    flow.destination.version = STEER_PV1_DRAFT_LAYOUT;
    flow.destination.tag = target->type == 1 ? STEER_PV1_ENDPOINT_IPV4 :
        target->type == 4 ? STEER_PV1_ENDPOINT_IPV6 : STEER_PV1_ENDPOINT_DOMAIN;
    flow.destination.address.data = target->bytes;
    flow.destination.address.len = target->length;
    flow.destination.port = target->port;
    accept_flow(c, &flow);
}
#ifdef STEER_PROTOTYPE_SOCKS_UDP
static void socks_udp_wake(void *user) {
    struct client *c=user;loop_timer_set(c->host->work,0);
}
static int socks_udp_authorize(void *user,const struct s5_address *a,struct steer_draft_datagram_rx_pool **pool) {
    (void)pool;
    struct client *c=user;
    struct steer_pv1_endpoint dest={.size=sizeof dest,.version=STEER_PV1_DRAFT_LAYOUT,
        .tag=a->type==1?STEER_PV1_ENDPOINT_IPV4:a->type==4?STEER_PV1_ENDPOINT_IPV6:STEER_PV1_ENDPOINT_DOMAIN,
        .address={a->bytes,a->length},.port=a->port};
    const char *principal=c->authenticated?c->socks->principal:"";
    struct steer_policy_input input={c->generation->number,
        {(const uint8_t *)c->socks->inbound,(uint32_t)strlen(c->socks->inbound)},
        {(const uint8_t *)principal,(uint32_t)strlen(principal)},&dest};
    struct steer_policy_decision decision;
    if(steer_policy_evaluate(c->generation->policy,&input,&decision).code)return 1;
    if(decision.action==STEER_POLICY_DIRECT)return 0;
    if(decision.action>=STEER_POLICY_STREAM_BINDING_BASE && c->generation->config) {
        uint32_t i=decision.action-STEER_POLICY_STREAM_BINDING_BASE;
        if(i>=c->generation->config->stream_outbound_count)return 1;
        const struct steer_prototype_stream_outbound *out=&c->generation->config->stream_outbounds[i];
        if(out->socks_datagram)return 0;
#ifdef FULL_TCP_BUDGETS
        if(c->host->socks_hy2_rx.slots && out->hy2_datagram && (a->type==1 || a->type==4)) {
            char ip[INET6_ADDRSTRLEN];
            if(!inet_ntop(a->type==1?AF_INET:AF_INET6,a->bytes,ip,sizeof ip) || !steer_hy2_udp_target_allowed(ip))return 1;
            *pool=&c->host->socks_hy2_rx;
            return 0;
        }
#endif
    }
    return 1;
}
static struct steer_pv1_error socks_udp_acquire(void *user,struct steer_pv1_span inbound,
    struct steer_pv1_span principal,uint64_t epoch,struct steer_draft_hy2_datagram_binding *out) {
    struct client *c=user;struct generation *g=c->generation;(void)inbound;(void)principal;(void)epoch;
    if(c->phase==CLOSING || c->host->current!=g || !g->datagrams)
        return (struct steer_pv1_error){STEER_PV1_POLICY_DENIED,0};
    struct steer_pv1_error e=steer_draft_binding_admit(g->datagram_binding,g->number,STEER_PV1_FLOW_DATAGRAM);
    if(e.code)return e;
    g->references++;
    *out=(struct steer_draft_hy2_datagram_binding){steer_draft_datagram_router_api(),g->datagrams,g,g->number};
    return (struct steer_pv1_error){0,0};
}
static void socks_udp_release(void *user,struct steer_draft_hy2_datagram_binding *binding) {
    struct client *c=user;struct generation *g=binding->lease;
    if(!g||!g->references||steer_draft_binding_unpin(g->datagram_binding).code)abort();
    g->references--;memset(binding,0,sizeof *binding);socks_udp_wake(c);
}
static void socks_udp_start(struct client *c) {
    struct s5_address bound;struct sockaddr_in peer={0};
    const char *principal=c->authenticated?c->socks->principal:"";
    if(c->input_length || c->source.tag!=STEER_PV1_ENDPOINT_IPV4 ||
       c->host->current!=c->generation)goto fail;
    peer.sin_family=AF_INET;peer.sin_port=htons(c->source.port);
    memcpy(&peer.sin_addr,c->source_bytes,4);
    struct steer_socks_datagram_config cfg={
        .inbound={(const uint8_t *)c->socks->inbound,(uint32_t)strlen(c->socks->inbound)},
        .principal={(const uint8_t *)principal,(uint32_t)strlen(principal)},
        .tcp_peer=peer,.requested_peer=c->codec.target,.generation=c->generation->number,
        .admission_epoch=c->generation->number,.idle_ms=60000,.user=c,
        .authorize=socks_udp_authorize,.wake=socks_udp_wake};
    struct steer_draft_hy2_datagram_services svc={c->host->loop,c->host->buffers,
        &c->host->datagram_budget,c,socks_udp_acquire,socks_udp_release};
    if(steer_socks_datagram_open(&cfg,&svc,&c->udp,&bound))goto fail;
    if(!s5_udp_result(&c->codec,0,&bound)){close_client(c);return;}
    reply(c,UDP_CONTROL);return;
fail:
    if(s5_udp_result(&c->codec,1,NULL))reply(c,CLOSING);else close_client(c);
}
#elif defined(STEER_LAB_SOCKS_B2)
static void associate(struct client *c)
{
    struct host *h = c->host;
    struct steer_pv1_flow_metadata flow = client_flow(c);
    flow.flow_class = STEER_PV1_FLOW_DATAGRAM;
    flow.destination = flow.source; /* not a destination grant */
    struct steer_lab_socks_udp_options opts = {h->loop,h->work,h->buffers,c->generation->datagrams,
        &h->socks_drops,&h->socks_udp_live,h->socks_udp_idle_ms};
    struct s5_address bound;
    uint8_t rep = steer_lab_socks_udp_create(&opts,&flow,c->tcp_fd,&c->codec.target,&bound,&c->udp);
    if (!s5_udp_result(&c->codec,rep,rep?NULL:&bound)) { close_client(c); return; }
    reply(c,rep?CLOSING:UDP_CONTROL);
}
static void monitor_control(struct client *c)
{
    if (c->input_length || !steer_lab_socks_udp_activate(c->udp)) { close_client(c); return; }
    loop_timer_set(c->deadline,c->host->socks_udp_idle_ms);
    (void)submit(&c->directions[0],c->down,0,0,c->host->chunk);
}
#endif
#ifdef STEER_LAB_VLESS_D1
#include "lab_mux.inc"
/* One connected, loopback-only UDP socket per admitted lab stream. Only
 * the host sees the fd. No datagram or session is shared across clients. */
static int vl_endpoint(struct client *c)
{
    const struct vl_request *r = &c->packets.target;
    struct steer_pv1_flow_metadata flow = client_flow(c);
    struct steer_pv1_endpoint dest = {.size = sizeof dest, .version = STEER_PV1_DRAFT_LAYOUT,
        .tag = r->address_type == 1 ? STEER_PV1_ENDPOINT_IPV4 : STEER_PV1_ENDPOINT_IPV6,
        .address = {r->address, (uint32_t)r->address_length}, .port = r->port};
    struct steer_policy_input in = {flow.generation, flow.inbound_id, flow.principal_id, &dest};
    struct steer_policy_decision decision;
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = htons(r->port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_port = htons(r->port),
                              .sin6_addr = in6addr_loopback};
    const struct sockaddr *peer;
    socklen_t len;
    if (r->address_type == 1 && r->address_length == 4 && !memcmp(r->address, &v4.sin_addr, 4)) {
        peer = (const struct sockaddr *)&v4; len = sizeof(v4);
    } else if (r->address_type == 3 && r->address_length == 16 && !memcmp(r->address, &v6.sin6_addr, 16)) {
        peer = (const struct sockaddr *)&v6; len = sizeof(v6);
    } else return 0;
    if (steer_policy_evaluate(c->generation->policy, &in, &decision).code ||
        decision.action != STEER_POLICY_DIRECT) return 0;
    c->packet_fd = socket(peer->sa_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    return c->packet_fd >= 0 && !connect(c->packet_fd, peer, len);
}
static void vl_received(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct client *c = arg;
    size_t off = c->vless.request.command == 3 ? 8 : 2;
    uint8_t *p = view(c, 1);
    ssize_t n;
    (void)events;
    if (!p) return;
    do { n = recv(fd, p + off, VL_PACKET_LIMIT, MSG_TRUNC); } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (n <= 0 || n > VL_PACKET_LIMIT ||
        vl_datagram_header(c->vless.request.command, (size_t)n, p, off) != off) {
        close_client(c); return;
    }
    loop_fd_del(l, fd);
    c->packet_armed = 0;
    (void)submit(&c->directions[1], c->down, 1, 0, (uint32_t)(n + off));
}
static void vl_watch(struct client *c)
{
    if (loop_fd_add(c->host->loop, c->packet_fd, EPOLLIN, vl_received, c)) close_client(c);
    else c->packet_armed = 1;
}
static void vl_input(struct client *c)
{
    uint8_t *p = view(c, 0);
    if (!p) return;
    while (c->input_length) {
        struct vl_payload data;
        enum vl_result rc = vl_datagram_parse(&c->packets, &c->vless.request,
            p + c->input_offset, c->input_length, &data);
        if (rc == VL_MORE) break;
        if (rc != VL_DONE || (c->packet_fd < 0 && !vl_endpoint(c))) {
            close_client(c); return;
        }
        ssize_t n;
        do { n = send(c->packet_fd, data.data, data.size, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
        if (n != (ssize_t)data.size) { close_client(c); return; }
        c->input_offset += (uint32_t)data.consumed;
        c->input_length -= (uint32_t)data.consumed;
        if (c->phase == HANDSHAKE) {
            c->codec.reply_length = vl_response_encode(c->codec.reply, sizeof(c->codec.reply));
            reply(c, VL_PACKETS); return;
        }
    }
    if (c->input_length >= c->host->chunk) { close_client(c); return; }
    if (c->input_offset && c->input_length) memmove(p, p + c->input_offset, c->input_length);
    c->input_offset = 0;
    (void)submit(&c->directions[0], c->down, 0, c->input_length, c->host->chunk - c->input_length);
}
#endif
static void handshake(struct client *c)
{
    uint8_t *p = view(c, 0);
    size_t consumed;
    enum s5_event event;
    if (!p) return;
    if (!c->socks) {
#ifdef STEER_LAB_VLESS_D1
        if (c->vless.result == VL_DONE) { vl_input(c); return; }
#endif
        enum vl_result result = vl_decoder_feed(&c->vless, p + c->input_offset,
                                                c->input_length, &consumed);
        c->input_offset += (uint32_t)consumed;
        c->input_length -= (uint32_t)consumed;
#ifdef STEER_LAB_VLESS_D1
#ifdef STEER_LAB_VLESS_TLS
        if (result == VL_DONE && c->vless.require_vision &&
            !steer_lab_stream_vision(c->ingress,c->identity.uuid,p+c->input_offset,&c->input_length)) {
            close_client(c); return;
        }
#endif
        if (result == VL_DONE && c->vless.request.command == 3 && getenv("STEER_LAB_MUX")) {
            mux_start(c); return;
        }
        if (result == VL_DONE && c->vless.request.command != 1) { vl_input(c); return; }
#endif
        if (result < 0 || (result == VL_DONE && c->vless.request.command != 1)) {
            close_client(c); return;
        }
        if (result == VL_DONE) {
            const struct vl_request *r = &c->vless.request;
#ifdef STEER_LAB_VLESS_D1
            if ((r->address_type == 1 && memcmp(r->address, "\x7f\0\0\1", 4)) ||
                (r->address_type == 3 && memcmp(r->address, &in6addr_loopback, 16))) {
                close_client(c); return;
            }
#endif
            struct s5_address target;
            target.type = r->address_type == 1 ? 1 : r->address_type == 3 ? 4 : 3;
            target.length = (uint8_t)r->address_length; target.port = r->port;
            memcpy(target.bytes, r->address, r->address_length);
            publish_flow(c, &target); return;
        }
        c->input_offset = 0;
        (void)submit(&c->directions[0], c->down, 0, 0, c->host->chunk);
        return;
    }
    event = s5_feed(&c->codec, p + c->input_offset, c->input_length, &consumed);
    c->input_offset += (uint32_t)consumed;
    c->input_length -= (uint32_t)consumed;
    if (event == S5_METHOD || event == S5_AUTH) reply(c, HANDSHAKE);
    else if (event == S5_ERROR) {
        if (c->codec.reply_length) reply(c, CLOSING);
        else close_client(c);
    } else if (event == S5_CONNECT) publish_flow(c, &c->codec.target);
#ifdef STEER_PROTOTYPE_SOCKS_UDP
    else if (event == S5_UDP_ASSOCIATE) socks_udp_start(c);
#elif defined(STEER_LAB_SOCKS_B2)
    else if (event == S5_UDP_ASSOCIATE) associate(c);
#endif
    else {
        c->input_offset = 0;
        (void)submit(&c->directions[0], c->down, 0, 0, c->host->chunk);
    }
}
static void relay_start(struct client *c)
{
    struct direction *d = &c->directions[0];
    if (c->input_length) (void)submit(d, c->up, 1, c->input_offset, c->input_length);
    else (void)submit(d, c->down, 0, 0, c->host->chunk);
    if (c->phase != CLOSING) (void)submit(&c->directions[1], c->up, 0, 0, c->host->chunk);
    c->input_length = c->input_offset = 0;
}
static void relay_done(struct client *c, unsigned index)
{
    struct direction *d = &c->directions[index];
    struct steer_pv1_stream_ref source = index ? c->up : c->down;
    struct steer_pv1_stream_ref target = index ? c->down : c->up;
    if (d->finishing) {
        d->finishing = 0; d->finished = 1;
        if (c->directions[1-index].finished) close_client(c);
        return;
    }
    if (d->writing) {
        if (!d->bytes) { close_client(c); return; }
        if (d->bytes < d->length) {
            (void)submit(d, target, 1, d->offset + d->bytes, d->length - d->bytes);
        } else (void)submit(d, source, 0, 0, c->host->chunk);
    } else if (d->bytes) (void)submit(d, target, 1, 0, d->bytes);
    else {
        d->eof = 1;
        if (!(target.api->capabilities(target.handle) & STEER_PV1_STREAM_CAP_HALF_CLOSE)) {
            close_client(c); return;
        }
        d->operation = target.api->finish_write(target.handle, finish_done, d);
        if (d->operation.disposition != STEER_PV1_PENDING)
            relay_error(c, d->operation.error.code, target.handle == c->up.handle);
        else { d->pending = 1; d->finishing = 1; }
    }
}
static void advance(struct client *c)
{
    unsigned i;
#ifdef STEER_PROTOTYPE_SOCKS_UDP
    if(c->udp && c->phase!=CLOSING && steer_socks_datagram_stopped(c->udp))close_client(c);
#endif
    if (c->route_completed) {
        c->route.operation.api->release(c->route.operation.handle);
        c->route_pending = c->route_completed = 0;
        if (c->phase != CLOSING) {
            if (!c->route_error) loop_timer_set(c->deadline, 30000);
            dial_reply(c, route_reply_code(c->route_error, c->dial_failure),
                       !c->route_error && c->bound.length ? &c->bound : NULL);
        }
    }
    for (i = 0; i < 2; ++i) {
        struct direction *d = &c->directions[i];
        if (!d->completed) continue;
        d->operation.operation.api->release(d->operation.operation.handle);
        d->pending = d->completed = 0;
        if (c->phase == CLOSING) continue;
        if (d->error) {
            int to_target = d->writing || d->finishing;
            relay_error(c, d->error, i == 0 ? to_target : !to_target);
            continue;
        }
#ifdef STEER_LAB_VLESS_D1
        if (c->phase == VL_MUX) {
            loop_timer_set(c->deadline,30000);
            if (!d->bytes) close_client(c);
            else if (!i) {
                c->input_length = d->offset+d->bytes;
                mux_pump(c);
            } else if (d->bytes < d->length)
                (void)submit(d,c->down,1,d->offset+d->bytes,d->length-d->bytes);
            else mux_pump(c);
            continue;
        }
        if (c->phase == VL_PACKETS) {
            loop_timer_set(c->deadline, 30000);
            if (!d->bytes) close_client(c);
            else if (!i) { c->input_length = d->offset + d->bytes; vl_input(c); }
            else if (d->bytes < d->length)
                (void)submit(d, c->down, 1, d->offset + d->bytes, d->length - d->bytes);
            else vl_watch(c);
            continue;
        }
#endif
        if (c->phase == UDP_CONTROL) {
            close_client(c); /* EOF or unexpected control payload */
        } else if (c->phase == RELAY) {
            loop_timer_set(c->deadline, 30000); relay_done(c, i);
        } else if (c->phase == HANDSHAKE) {
            if (!d->bytes) close_client(c);
            else { c->input_offset = 0; c->input_length = d->offset + d->bytes; handshake(c); }
        } else if (c->phase == REPLY) {
            if (!d->bytes) { close_client(c); continue; }
            if (d->bytes < d->length) {
                (void)submit(d, c->down, 1, d->offset + d->bytes, d->length - d->bytes);
            } else if (c->after_reply == CLOSING) close_client(c);
            else {
                c->phase = c->after_reply;
                if (c->phase == RELAY) relay_start(c);
#ifdef STEER_LAB_VLESS_D1
                else if (c->phase == VL_MUX) {
                    loop_timer_set(c->deadline,30000);
                    mux_pump(c);
                }
                else if (c->phase == VL_PACKETS) {
                    loop_timer_set(c->deadline, 30000);
                    vl_watch(c);
                    if (c->phase != CLOSING) vl_input(c);
                }
#endif
#ifdef STEER_LAB_SOCKS_B2
                else if (c->phase == UDP_CONTROL) monitor_control(c);
#else
                else if(c->phase == UDP_CONTROL) {
                    loop_timer_stop(c->deadline);
                    (void)submit(&c->directions[0],c->down,0,0,c->host->chunk);
                }
#endif
                else handshake(c);
            }
        }
    }
#ifdef STEER_LAB_SOCKS_B2
    steer_lab_socks_udp_advance(&c->udp);
    if (c->udp) return;
#endif
    if (c->phase == CLOSING && !c->release_failed && !c->route_pending &&
        !c->directions[0].pending && !c->directions[1].pending) {
#ifdef STEER_PROTOTYPE_SOCKS_UDP
        if(c->udp) {
            if(steer_socks_datagram_destroy(c->udp)) {
                if(steer_socks_datagram_quarantined(c->udp)) {
                    c->release_failed=1;
                    fputs("SOCKS UDP provider release refused; client quarantined\n",stderr);
                } else loop_timer_set(c->host->work,10);
                return;
            }
            c->udp=NULL;
        }
#endif
        struct steer_pv1_stream_ref *streams[2] = {&c->up, &c->down};
        for (i = 0; i < 2; ++i) if (streams[i]->handle) {
            if (streams[i]->api->release(streams[i]->handle).code) {
                /* Contract violation: retain the handle, client budget and
                 * generation. Do not retry a foreign release on every pump. */
                c->release_failed = 1;
                fputs("stream provider release refused; client quarantined\n", stderr);
                return;
            }
            memset(streams[i], 0, sizeof(*streams[i]));
        }
        for (i = 0; i < 2; ++i)
            if (c->directions[i].buffer)
                c->host->buffer_api->release(c->host->buffers, c->directions[i].buffer);
        loop_timer_free(c->deadline); c->deadline = NULL;
        /* All route/IO callbacks and origin operation references are gone. */
        if (c->socks) c->generation->socks_sessions--;
        else c->generation->references--;
        c->live = 0; c->host->live--;
        unsigned slot = (unsigned)(c - c->host->clients);
        /* close_client may have marked this slot again inside advance. */
        if (c->host->client_limit > CLIENTS)
            steer_client_ready_clear(&c->host->ready_clients, slot);
        steer_client_slot_return(&c->host->slots, slot);
    }
}
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
static void tls_worker_drained(void *arg)
{
    struct host *h=arg;
    loop_timer_set(h->work,0); /* destroy after notification returns */
}
#endif
static void work(struct loop *l, struct loop_timer *t, void *arg)
{
    struct host *h = arg; unsigned i;
    (void)t;
    if (h->client_limit == CLIENTS) {
        for (i = 0; i < CLIENTS; ++i) if (h->clients[i].live) advance(&h->clients[i]);
    } else {
        /* Select before dispatch: re-marking from advance is for the next
         * turn. No accept can reuse a slot in the middle of this callback. */
        unsigned batch[CLIENTS];
        unsigned count = steer_client_ready_batch(&h->ready_clients, batch, CLIENTS);
        for (i = 0; i < count; ++i) advance(&h->clients[batch[i]]);
    }
#ifdef STEER_PROTOTYPE_HY2
    int pending=reap_hy2_listeners(h);
#else
    int pending=0;
#endif
    if(h->stopping&&h->preparer) {
        if(!steer_prototype_prepare_destroy(h->preparer))h->preparer=NULL;
        else { pending=1;loop_timer_set(h->work,10); }
    }
    reap_generations(h);
    if (h->stopping && !h->live && !h->store_busy && !pending) {
        h->current = NULL;
        reap_generations(h); /* release route-generation resolver references */
        unsigned generations = 0;
        for (i = 0; i < GENERATIONS; ++i) generations += h->generations[i].number != 0;
        if (generations || (h->resolver && steer_draft_resolver_jobs(h->resolver))) {
            loop_timer_set(h->work, 10); /* cancelled NSS still owns bounded job */
        }
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
        else if(h->tls_worker){
            if(!h->tls_worker_stopping){
                h->tls_worker_stopping=1;
                steer_draft_host_worker_stop(h->tls_worker);
            }else if(!steer_draft_host_worker_destroy(h->tls_worker).code){
                h->tls_worker=NULL;loop_stop(l,0);
            }
        }
#endif
        else loop_stop(l, 0);
    }
    if (h->client_limit > CLIENTS && steer_client_ready_pending(&h->ready_clients))
        loop_timer_set(h->work, 0);
}
static void accept_clients(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct listener *listener = arg;
    struct host *h = listener->host; unsigned attempt;
    (void)events;
    for (attempt = 0; attempt < CLIENTS; ++attempt) {
        struct client *c;
        struct sockaddr_storage peer; socklen_t peer_length = sizeof(peer);
        int accepted = accept4(fd, (struct sockaddr *)&peer, &peer_length, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (accepted < 0) { if (errno == EINTR) continue; return; }
        struct generation *g = h->current;
        if (!listener->active || !g
#ifdef STEER_PROTOTYPE_WG_NETNS
            ||h->wg_fenced
#endif
        ) { close(accepted); continue; }
        struct socks_instance *socks = NULL;
        if (listener->spec.protocol == STEER_PROTOTYPE_SOCKS) {
            socks = &g->socks[listener - h->listeners];
            if (!socks->admitting) { close(accepted); continue; }
        } else if (listener->spec.protocol != STEER_PROTOTYPE_VLESS) { close(accepted); continue; }
        int slot = steer_client_slot_take(&h->slots);
        if (slot < 0) { close(accepted); continue; }
        c = &h->clients[slot]; memset(c, 0, sizeof(*c));
        c->host = h; c->live = 1; h->live++;
#ifdef STEER_LAB_VLESS_D1
        c->packet_fd = -1;
#endif
        c->generation = g; c->socks = socks;
#ifdef STEER_PROTOTYPE_WG_NETNS
        if(h->wg)c->wg_revision=steer_prototype_wg_revision(h->wg);
#endif
        if (socks) g->socks_sessions++;
        else { g->references++; c->identity = listener->identity; }
        c->source.size = sizeof(c->source); c->source.version = STEER_PV1_DRAFT_LAYOUT;
        c->source.address.data = c->source_bytes;
        if (peer.ss_family == AF_INET) {
            const struct sockaddr_in *a = (const struct sockaddr_in *)&peer;
            c->source.tag = STEER_PV1_ENDPOINT_IPV4; c->source.address.len = 4;
            c->source.port = ntohs(a->sin_port); memcpy(c->source_bytes, &a->sin_addr, 4);
        } else {
            const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&peer;
            c->source.tag = STEER_PV1_ENDPOINT_IPV6; c->source.address.len = 16;
            c->source.port = ntohs(a->sin6_port); memcpy(c->source_bytes, &a->sin6_addr, 16);
        }
        c->deadline = loop_timer_new(l, deadline, c);
        c->directions[0].client = c; c->directions[1].client = c;
        struct steer_pv1_stream *native = NULL;
        if (!c->deadline || steer_draft_stream_adopt(h->runtime, accepted, &native).code) {
            close(accepted); close_client(c); continue;
        }
        if (
#ifdef STEER_LAB_VLESS_TLS
            (!socks && !steer_lab_stream_tls(native, g->tls_server)) ||
#endif
            steer_draft_backend_wrap_native(h->backend_runtime, native, NULL, &c->down).code) {
            steer_draft_stream_api()->close(native);
            (void)steer_draft_stream_api()->release(native);
            close_client(c); continue;
        }
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_VLESS_TLS)
        c->ingress = native;
#endif
        if (h->buffer_api->allocate(h->buffers, h->chunk, &c->directions[0].buffer).code ||
            h->buffer_api->allocate(h->buffers, h->chunk, &c->directions[1].buffer).code) {
            close_client(c); continue;
        }
        if (socks) {
            s5_init(&c->codec, socks->user ? S5_USERPASS : S5_NOAUTH, verify_socks, c);
#ifdef STEER_PROTOTYPE_SOCKS_UDP
            if(socks->udp_associate && !s5_enable_udp(&c->codec)){close_client(c);continue;}
#elif defined(STEER_LAB_SOCKS_B2)
            if ((!c->generation->config || c->generation->config->format == STEER_STORE_FORMAT_PROTOTYPE)
                && !s5_enable_udp(&c->codec)) { close_client(c); continue; }
            c->tcp_fd = accepted;
#endif
        }
#ifdef STEER_LAB_VLESS_D1
#ifdef STEER_LAB_VLESS_TLS
        else if (getenv("STEER_LAB_VISION"))
            vl_decoder_init_vision(&c->vless,verify_uuid,c,
                getenv("STEER_LAB_XUDP") && !strcmp(getenv("STEER_LAB_XUDP"),"1"));
#endif
        else if (getenv("STEER_LAB_MUX") || (getenv("STEER_LAB_XUDP") && !strcmp(getenv("STEER_LAB_XUDP"), "1")))
            vl_decoder_init_mux(&c->vless, verify_uuid, c);
#endif
        else vl_decoder_init(&c->vless, verify_uuid, c);
        loop_timer_set(c->deadline, 5000);
        (void)submit(&c->directions[0], c->down, 0, 0, h->chunk);
    }
}
#ifdef STEER_PROTOTYPE_HY2
static void retire_hy2_outbounds(struct generation *g) {
    if(g) for(unsigned i=0;i<g->prepared_outbounds;i++) {
        steer_hy2_stream_backend_retire(g->hy2_out[i]);
        steer_hy2_datagram_backend_retire(g->hy2_udp_out[i]);
#ifdef STEER_PROTOTYPE_SOCKS_UDP
        steer_socks_udp_backend_retire(g->socks_udp_out[i]);
#endif
    }
}
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
static uint64_t inbound_deadline(void);
#endif
static void stop_host(struct host *h)
{
    unsigned i;
    h->stopping = 1;
#ifdef STEER_LAB_VLESS_D1
    h->generations[1].preparing = 0;
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
    /* The loop serializes this decision with writer_ready. A staged slot
     * takes the shutdown finish path after its actual writer receipt. */
    if(h->inbound_runtime&&!h->inbound.staged&&h->inbound.committed.generation&&
       !h->inbound.committed.without_wg){
        h->inbound.fenced=1;
        h->inbound.barrier_state=STEER_INBOUND_BARRIER_UNKNOWN;
        int rc=h->inbound.barrier_close(h->inbound.context,&h->inbound.candidate.guard,
            inbound_deadline(),&h->inbound.barrier_state);
        if(rc||h->inbound.barrier_state!=STEER_INBOUND_BARRIER_CLOSED)h->inbound_shutdown_error=1;
    }
#endif
    set_socks_admission(h->current, 0);
#ifdef STEER_PROTOTYPE_HY2
    retire_hy2_outbounds(h->current);
#endif
    if(h->preparer)steer_prototype_prepare_stop(h->preparer);
    if (h->control_fd >= 0) {
        loop_fd_del(h->loop, h->control_fd); close(h->control_fd); h->control_fd = -1;
    }
    if (h->controls) for (i = 0; i < CONTROLS; ++i) close_control(&h->controls[i]);
    for (i = 0; i < LISTENERS; ++i) close_listener(h,&h->listeners[i]);
    for (i = 0; i < h->client_limit; ++i) if (h->clients[i].live) close_client(&h->clients[i]);
    loop_timer_set(h->work, 0);
}
static void stop_signal(struct loop *l, int signo, void *arg)
{
    (void)l; (void)signo;
    stop_host(arg);
}
static int hex_digit(unsigned char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    if (value >= 'A' && value <= 'F') return value - 'A' + 10;
    return -1;
}
static int parse_uuid(const char *text, uint8_t uuid[16])
{
    size_t i, out = 0;
    if (!text || strlen(text) != 36) return 0;
    for (i = 0; i < 36;) {
        int high, low;
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (text[i++] != '-') return 0;
            continue;
        }
        high = hex_digit((unsigned char)text[i++]);
        low = hex_digit((unsigned char)text[i++]);
        if (high < 0 || low < 0) return 0;
        uuid[out++] = (uint8_t)(high * 16 + low);
    }
    return out == 16;
}
static struct steer_pv1_error select_stream(void *context,
    const struct steer_pv1_flow_metadata *flow, uint32_t *index)
{
    struct steer_policy_input input = {flow->generation, flow->inbound_id,
                                      flow->principal_id, &flow->destination};
    struct steer_policy_decision decision;
    struct steer_pv1_error error = steer_policy_evaluate(context, &input, &decision);
    *index = STEER_DRAFT_STREAM_ROUTE_BLOCK;
    if (!error.code) {
        if (decision.action == STEER_POLICY_DIRECT) *index = 0;
        else if (decision.action >= STEER_POLICY_STREAM_BINDING_BASE)
            *index = 1 + decision.action - STEER_POLICY_STREAM_BINDING_BASE;
    }
    return error;
}
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
static struct steer_pv1_error select_verified(void *ctx,const struct steer_pv1_flow_metadata *flow,uint32_t *index)
{
    /* Only the first named outbound exists in this registry. Never expose
     * the private native or TLS connector as a selectable direct route. */
    struct steer_pv1_error error=select_stream(ctx,flow,index);
    *index=!error.code && *index==1 ? 0 : STEER_DRAFT_STREAM_ROUTE_BLOCK;
    return error;
}
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
static struct steer_pv1_error select_wg_stream(void *context,const struct steer_pv1_flow_metadata *flow,
    uint32_t *index){
    const struct steer_prototype_wg *w=context;
    /* This registry has exactly one binding: the kernel-pinned connector.
     * No general direct or resolver binding is installed in this profile. */
    *index=steer_prototype_wg_select(w,steer_prototype_wg_revision(w),flow)?0:STEER_DRAFT_STREAM_ROUTE_BLOCK;
    return (struct steer_pv1_error){STEER_PV1_OK,0};
}
#endif
static void generation_retired(void *arg)
{
    struct generation *g = arg;
    loop_timer_set(g->host->work, 0);
}
#ifdef STEER_LAB_SOCKS_B2
static void upstream_finalized(void *arg, const struct steer_draft_binding_identity *identity)
{
    struct generation *g = arg;
    (void)identity;
    ++g->upstream_finalized;
    generation_retired(g);
}
static int destroy_upstream(struct generation *g)
{
    if (!g->upstream.udp_lease) return 1;
    if (!g->upstream_retired) {
        (void)steer_draft_binding_retire(g->upstream.udp_lease);
        g->upstream_retired = 1;
    }
    if (!g->upstream_finalized || steer_draft_binding_lease_destroy(g->upstream.udp_lease).code) return 0;
    g->upstream.udp_lease = NULL;
    return 1;
}
#endif
struct outbound_credentials {
    uint8_t uuid[16];
    struct steer_pv1_span username, password;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    struct steer_draft_named_tls *verified;
#endif
#ifdef STEER_PROTOTYPE_HY2
    struct steer_hy2_profile *hy2;
    struct steer_hy2_profile *hy2_udp;
#endif
};
static int prepare_stream_routes(struct host *h, struct generation *g,
                                 struct outbound_credentials *credentials)
{
    g->host = h;
    struct steer_draft_resolver *resolver = h->resolver;
#ifdef STEER_LAB_SOCKS_B2
    if (h->standalone_socks) resolver = NULL; /* retain the numeric-only legacy CLI TCP profile */
#endif
    if (steer_draft_native_stream_backend_create(h->loop, h->runtime, h->backend_runtime,
        resolver, g->number, g->number, CLIENTS, 16*CLIENTS + 2*(h->client_limit-CLIENTS),
        generation_retired, g, &g->native).code) return 0;
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->wg&&steer_draft_native_stream_socket_guard(g->native,steer_prototype_wg_bind_stream,h->wg).code)
        return 0;
#endif
    struct steer_draft_stream_binding bindings[1 + STEER_POLICY_STREAM_BINDINGS_MAX];
    unsigned count = 1;
    bindings[0] = *steer_draft_native_stream_binding(g->native);
#ifdef STEER_LAB_SOCKS_B2
    if (h->upstream.server.port) {
        g->upstream = h->upstream;
        g->upstream.loop = h->loop;
        g->upstream.drops = &h->socks_drops;
        struct steer_pv1_endpoint server = socks_endpoint(&g->upstream.server);
        struct steer_pv1_span user = {0}, password = {0};
        if (g->upstream.user) {
            user.data = (const uint8_t *)g->upstream.user;
            user.len = (uint32_t)strlen(g->upstream.user);
            password.data = (const uint8_t *)g->upstream.password;
            password.len = (uint32_t)strlen(g->upstream.password);
        }
        if (steer_draft_socks_stream_backend_create(h->loop, h->buffers, &bindings[0],
            &server, user, password, g->number, 1, CLIENTS, 16*CLIENTS,
            generation_retired, g, &g->socks_out[0]).code) return 0;
        g->prepared_outbounds = 1;
        /* The native connector is private to the upstream. */
        bindings[0] = *steer_draft_socks_stream_binding(g->socks_out[0]);
    }
#endif
#if defined(STEER_PROTOTYPE_VLESS_OUTBOUND) || defined(STEER_PROTOTYPE_SOCKS_OUTBOUND) || defined(STEER_PROTOTYPE_HY2) || defined(STEER_PROTOTYPE_WG_NETNS)
    if (g->config) for (uint32_t i = 0; i < g->config->stream_outbound_count; ++i) {
        const struct steer_prototype_stream_outbound *cfg = &g->config->stream_outbounds[i];
#if defined(STEER_PROTOTYPE_VLESS_OUTBOUND) || defined(STEER_PROTOTYPE_SOCKS_OUTBOUND)
        struct steer_pv1_endpoint upstream = {sizeof upstream, STEER_PV1_DRAFT_LAYOUT,
            cfg->endpoint_tag, {cfg->address, cfg->endpoint_tag == STEER_PV1_ENDPOINT_IPV4 ? 4 : 16},
            cfg->port, 0};
#endif
        switch(cfg->protocol){
#ifdef STEER_PROTOTYPE_WG_NETNS
        case STEER_PROTOTYPE_WIREGUARD:
            if(!g->wg_stream||steer_draft_native_stream_backend_create(h->loop,h->runtime,h->backend_runtime,
                NULL,g->number,g->number==1?2:1,CLIENTS,16*CLIENTS,generation_retired,g,&g->wg_native).code||
               steer_draft_native_stream_socket_guard(g->wg_native,steer_draft_wg_stream_bind,g->wg_stream).code)return 0;
            bindings[count++]=*steer_draft_native_stream_binding(g->wg_native);
            break;
#endif
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
        case STEER_PROTOTYPE_VLESS: {
            unsigned n = expanded_vless(h) ? h->client_limit : CLIENTS;
            const struct steer_draft_stream_binding *lower=&bindings[0];
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
            if(h->socks_vpn.named_vless_tls || cfg->ca_ref[0]){
                if(!h->tls_worker || i!=0 || !cfg->ca_ref[0] || steer_draft_named_tls_bind(h->loop,h->buffers,
                    h->tls_worker,lower,&credentials[i].verified,g->number,i+2,generation_retired,g,&g->verified).code)return 0;
                lower=steer_draft_tls_stream_binding(g->verified);n=VERIFIED_CLIENTS;
            }
#endif
            if (steer_draft_vless_stream_backend_create(h->loop, h->buffers, lower,
                &upstream, credentials[i].uuid, g->number, i + 1, n, 2*n, 2*n*CAPACITY,
                16*CLIENTS, generation_retired, g, &g->vless[i]).code) return 0;
            bindings[count++] = *steer_draft_vless_stream_binding(g->vless[i]);
            break;
        }
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
        case STEER_PROTOTYPE_SOCKS:
            if (steer_draft_socks_stream_backend_create(h->loop, h->buffers, &bindings[0],
                &upstream, credentials[i].username, credentials[i].password, g->number, i + 1,
                CLIENTS, 16*CLIENTS, generation_retired, g, &g->socks_out[i]).code) return 0;
            bindings[count++] = *steer_draft_socks_stream_binding(g->socks_out[i]);
            break;
#endif
#ifdef STEER_PROTOTYPE_HY2
        case STEER_PROTOTYPE_HYSTERIA2:
            if(steer_hy2_profile_set_tcp_limit(credentials[i].hy2,h->hy2_tcp_limit))return 0;
            if (steer_hy2_stream_backend_create(h->loop,h->buffers,credentials[i].hy2,
                g->number,i+1,4*CLIENTS,2*CLIENTS*CAPACITY,16*CLIENTS,
                STEER_PROTOTYPE_HY2_OUTBOUND_DRAIN_MS,generation_retired,g,&g->hy2_out[i]).code)return 0;
            credentials[i].hy2=NULL;
            bindings[count++]=*steer_hy2_stream_binding(g->hy2_out[i]);
            break;
#endif
        default: return 0;
        }
        g->prepared_outbounds++;
    }
#else
    (void)credentials;
#endif
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->socks_vpn.named_vless_tls)return count==2 && g->verified &&
        !steer_draft_stream_routes_create(h->loop,g->number,VERIFIED_CLIENTS,VERIFIED_CLIENTS,
            bindings+1,1,select_verified,g->policy,NULL,&g->streams).code;
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->wg)return !steer_draft_stream_routes_create(h->loop,g->number,CLIENTS,CLIENTS,
        bindings,count,select_wg_stream,h->wg,NULL,&g->streams).code;
#endif
    return !steer_draft_stream_routes_create(h->loop, g->number, CLIENTS, h->client_limit,
        bindings, count, select_stream, g->policy,
        NULL, &g->streams).code;
}
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_SOCKS_B2)
#ifndef STEER_LAB_SOCKS_B2
static struct steer_pv1_error select_datagram(void *context,const struct steer_pv1_flow_metadata *flow,uint32_t *action){
    struct generation *g=context;
    struct steer_policy_input input={flow->generation,flow->inbound_id,flow->principal_id,&flow->destination};
    struct steer_policy_decision decision;struct steer_pv1_error error=steer_policy_evaluate(g->policy,&input,&decision);
    *action=STEER_DRAFT_DATAGRAM_ROUTE_BLOCK_INDEX;
    if(!error.code&&decision.action==STEER_POLICY_DIRECT)*action=0;
    else if(!error.code&&decision.action>=STEER_POLICY_STREAM_BINDING_BASE) {
        uint32_t i=decision.action-STEER_POLICY_STREAM_BINDING_BASE;
        if(i<STEER_POLICY_STREAM_BINDINGS_MAX)*action=g->udp_index[i];
    }
    return error;
}
#else
static struct steer_pv1_error select_datagram(void *context,const struct steer_pv1_flow_metadata *flow,uint32_t *index){
    struct steer_pv1_error e=select_stream(context,flow,index);
    if(*index==STEER_DRAFT_STREAM_ROUTE_BLOCK)*index=STEER_DRAFT_DATAGRAM_ROUTE_BLOCK_INDEX;
    return e;
}
#endif
static void datagram_finalized(void *user,const struct steer_draft_binding_identity *identity){
    struct generation *g=user;(void)identity;g->datagram_finalized=1;loop_timer_set(g->host->work,0);
}
static void retire_datagram_generation(struct generation *g){
    if(g->datagrams)steer_draft_datagram_router_quiesce(g->datagrams);
    if(g->datagram_binding&&!g->datagram_retired){
        (void)steer_draft_binding_retire(g->datagram_binding);g->datagram_retired=1;
    }
}
static void datagram_drained(void *user,struct steer_draft_datagram_router *router){
    struct generation *g=user;if(g->datagrams!=router)abort();
    /* Destroy only from the separate host-owner turn, after notification. */
    loop_timer_set(g->host->work,0);
}
static int prepare_datagram_routes(struct host *h,struct generation *g,struct outbound_credentials *credentials){
    struct steer_draft_binding_identity identity={.size=sizeof identity,.version=STEER_PV1_DRAFT_LAYOUT,
        .generation=g->number,.instance_token=g->number,.provider_id={(const uint8_t *)"native-udp",10},
        .prepared_capabilities=STEER_DRAFT_DATAGRAM_BINDING_PREPARED|STEER_DRAFT_DATAGRAM_BINDING_TARGET_DOMAIN,.flow_class=STEER_PV1_FLOW_DATAGRAM};
    struct steer_draft_datagram_route_limits limits={64,64,8,256,8*65507+262144,60000000000ULL};
#ifdef FULL_TCP_BUDGETS
    /* Routed I/O charges pending receives as well as sends. Keep all of the
     * existing upload allowance even when both receive pools are full. */
    limits.max_queued_bytes+=(uint64_t)h->socks_hy2_rx.slots*h->socks_hy2_rx.capacity;
#elif defined(STEER_LAB_SOCKS_B2)
    limits.max_queued_bytes += 2ull*limits.max_targets*STEER_LAB_SOCKS_UDP_PAYLOAD;
    (void)credentials;
    if(!h->resolver)identity.prepared_capabilities=STEER_DRAFT_DATAGRAM_BINDING_PREPARED;
#endif
    if(steer_draft_binding_lease_create(h->loop,&identity,4096,datagram_finalized,g,&g->datagram_binding).code||
       steer_draft_datagram_runtime_create(h->loop,h->buffers,limits.max_targets,limits.max_operations,limits.max_queued_bytes,&g->datagram_native).code)return 0;
    if(h->resolver&&steer_draft_datagram_use_resolver(g->datagram_native,h->resolver).code)return 0;
#ifdef STEER_LAB_SOCKS_B2
    struct steer_draft_datagram_binding binding={h->loop,g->datagram_binding,steer_draft_datagram_backend_api(),g->datagram_native};
    if(g->upstream.server.port){
        identity.provider_id=(struct steer_pv1_span){(const uint8_t *)"steer.socks5",12};
        if(steer_draft_binding_lease_create(h->loop,&identity,4096,upstream_finalized,g,&g->upstream.udp_lease).code)return 0;
        g->upstream.datagrams=g->datagram_native;
        binding=(struct steer_draft_datagram_binding){h->loop,g->upstream.udp_lease,steer_lab_socks_datagram_backend(),&g->upstream};
    }
    if(steer_draft_datagram_router_create_registry(h->loop,h->buffers,g->datagram_binding,
        &binding,1,&limits,select_datagram,g->policy,&g->datagrams).code)return 0;
#else
    struct steer_draft_datagram_binding bindings[1+STEER_POLICY_STREAM_BINDINGS_MAX];
    uint32_t count=1;
    bindings[0]=(struct steer_draft_datagram_binding){h->loop,g->datagram_binding,steer_draft_datagram_backend_api(),g->datagram_native};
    for(unsigned i=0;i<STEER_POLICY_STREAM_BINDINGS_MAX;i++)g->udp_index[i]=STEER_DRAFT_DATAGRAM_ROUTE_BLOCK_INDEX;
    if(g->config)for(unsigned i=0;i<g->config->stream_outbound_count;i++) {
#ifdef STEER_PROTOTYPE_SOCKS_UDP
        if(g->config->stream_outbounds[i].socks_datagram) {
            const struct steer_prototype_stream_outbound *out=&g->config->stream_outbounds[i];
            struct sockaddr_in upstream={.sin_family=AF_INET,.sin_port=htons(out->port)};
            memcpy(&upstream.sin_addr,out->address,4);
            if(steer_socks_udp_backend_create(h->loop,h->buffers,&upstream,g->number,i+1,
                4*CLIENTS,2*CLIENTS*CAPACITY,16*CLIENTS,STEER_PROTOTYPE_HY2_OUTBOUND_DRAIN_MS,
                generation_retired,g,&g->socks_udp_out[i]).code)return 0;
            g->udp_index[i]=count;bindings[count++]=*steer_socks_udp_backend_binding(g->socks_udp_out[i]);
            continue;
        }
#endif
        if(!g->config->stream_outbounds[i].hy2_datagram)continue;
#ifdef FULL_TCP_BUDGETS
        if(h->socks_hy2_rx.slots && (!credentials || steer_hy2_profile_expand_udp(credentials[i].hy2_udp,&h->named_hy2_udp)))return 0;
#endif
        if(!credentials||!credentials[i].hy2_udp||
           steer_hy2_datagram_backend_create(h->loop,h->buffers,credentials[i].hy2_udp,g->number,i+1,
             4*CLIENTS,2*CLIENTS*CAPACITY,16*CLIENTS,STEER_PROTOTYPE_HY2_OUTBOUND_DRAIN_MS,
             generation_retired,g,&g->hy2_udp_out[i]).code)return 0;
        credentials[i].hy2_udp=NULL;
        g->udp_index[i]=count;bindings[count++]=*steer_hy2_datagram_binding(g->hy2_udp_out[i]);
    }
    if(steer_draft_datagram_router_create_registry(h->loop,h->buffers,g->datagram_binding,
        bindings,count,&limits,select_datagram,g,&g->datagrams).code)return 0;
#endif
    return !steer_draft_datagram_router_on_drained(g->datagrams,datagram_drained,g).code;
}
#endif
static int destroy_generation(struct generation *g)
{
    g->preparing = 0;
    set_socks_admission(g, 0);
    if (g->references || g->socks_sessions) return 0;
#ifdef STEER_PROTOTYPE_HY2
    retire_hy2_outbounds(g);
#endif
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_SOCKS_B2)
    retire_datagram_generation(g);
    if(g->datagrams){
        steer_draft_datagram_router_close(g->datagrams);
        if(steer_draft_datagram_router_destroy(g->datagrams).code)return 0;
        g->datagrams=NULL;
    }
    if(g->datagram_native){if(steer_draft_datagram_runtime_destroy(g->datagram_native).code)return 0;g->datagram_native=NULL;}
    if(g->datagram_binding){
        if(!g->datagram_finalized||steer_draft_binding_lease_destroy(g->datagram_binding).code)return 0;
        g->datagram_binding=NULL;
    }
#endif
    if (g->streams) {
        if (steer_draft_stream_routes_destroy(g->streams).code) return 0;
        g->streams = NULL;
    }
    /* Release router pins first, then layers, then the lower TCP binding. */
    for (unsigned i = 0; i < g->prepared_outbounds; ++i) {
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
        if(g->vless[i])(void)steer_draft_vless_stream_backend_retire(g->vless[i]);
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
        steer_draft_socks_stream_backend_retire(g->socks_out[i]);
#endif
    }
    while (g->prepared_outbounds) {
        unsigned i = g->prepared_outbounds - 1;
        (void)i;
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
        if(g->vless[i]&&steer_draft_vless_stream_backend_destroy(g->vless[i]).code)return 0;
        g->vless[i]=NULL;
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
        if(g->socks_out[i]&&steer_draft_socks_stream_backend_destroy(g->socks_out[i]).code)return 0;
        g->socks_out[i]=NULL;
#endif
#ifdef STEER_PROTOTYPE_HY2
        if(g->hy2_out[i]&&steer_hy2_stream_backend_destroy(g->hy2_out[i]).code)return 0;
        g->hy2_out[i]=NULL;
        if(g->hy2_udp_out[i]&&steer_hy2_datagram_backend_destroy(g->hy2_udp_out[i]).code)return 0;
        g->hy2_udp_out[i]=NULL;
#ifdef STEER_PROTOTYPE_SOCKS_UDP
        if(g->socks_udp_out[i]&&steer_socks_udp_backend_destroy(g->socks_udp_out[i]).code)return 0;
        g->socks_udp_out[i]=NULL;
#endif
#endif
        g->prepared_outbounds--;
    }
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    /* Also covers failure between TLS bind and upper create (count still 0).
     * Do not release the generation slot on public close or mere retire. */
    if(g->verified){
        (void)steer_draft_tls_stream_backend_retire(g->verified);
        if(steer_draft_tls_stream_backend_destroy(g->verified).code)return 0;
        g->verified=NULL;
    }
#endif
#ifdef STEER_LAB_SOCKS_B2
    if (!destroy_upstream(g)) return 0;
#endif
    if (g->native) {
        (void)steer_draft_native_stream_backend_retire(g->native);
        if (steer_draft_native_stream_backend_destroy(g->native).code) return 0;
        g->native = NULL;
    }
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(g->wg_native){
        (void)steer_draft_native_stream_backend_retire(g->wg_native);
        if(steer_draft_native_stream_backend_destroy(g->wg_native).code)return 0;
        g->wg_native=NULL;
    }
    uint64_t resource=steer_draft_wg_stream_generation(g->wg_stream);
    steer_draft_wg_stream_destroy(g->wg_stream);
    g->wg_stream=NULL;
    if(g->wg_staged&&!g->host->wg_fenced){
        if(!resource)resource=g->number; /* failed physical staging, possibly journaled */
        int pinned=0;
        for(unsigned i=0;i<GENERATIONS;i++)
            if(steer_draft_wg_stream_generation(g->host->generations[i].wg_stream)==resource)pinned=1;
        if(!pinned&&steer_linked_wg_retire(g->host->linked_wg,resource))
            g->host->wg_retire_error=1; /* retain ambiguous journal state until restart */
        g->wg_staged=0;
    }
#endif
    if (g->routes) {
        if (steer_draft_routes_destroy(g->routes).code) return 0;
        g->routes = NULL;
    }
#ifdef STEER_LAB_VLESS_TLS
    steer_lab_tls_server_free(g->tls_server);
#endif
    if (g->config) steer_prototype_config_destroy(g->config);
    else steer_policy_destroy(g->policy);
    free(g->document);
    memset(g, 0, sizeof(*g));
    return 1;
}
static void reap_generations(struct host *h)
{
    unsigned i;
    for (i = 0; i < GENERATIONS; ++i) {
        struct generation *g = &h->generations[i];
        if (g != h->current && g->number && !g->references && !g->socks_sessions && !g->preparing)
            destroy_generation(g);
    }
}
static int initialize_host(struct host *h, struct client *clients, struct loop *loop)
{
    unsigned i;
    unsigned n = h->client_limit ? h->client_limit : CLIENTS;
    unsigned slots = n;
    h->loop = loop;
    h->client_limit = n;
    h->chunk = n == CLIENTS || expanded_vless(h) ? CAPACITY : DIRECT_CHUNK;
    struct steer_draft_buffer_limits limits = steer_draft_prototype_buffer_limits(n,h->chunk,0);
#ifdef STEER_PROTOTYPE_HY2
    steer_draft_hy2_datagram_budget_init(&h->datagram_budget);
    /* Keep the original TCP byte and slot reserve even at full UDP envelope. */
    if (n == CLIENTS) limits=steer_draft_prototype_buffer_limits(n,h->chunk,1);
#ifdef FULL_TCP_BUDGETS
    limits.max_buffers+=h->socks_hy2_rx.slots;
    limits.max_bytes+=(uint64_t)h->socks_hy2_rx.slots*(h->socks_hy2_rx.capacity+256u);
#endif
#endif
#if defined(STEER_PROTOTYPE_VLESS_OUTBOUND) || defined(STEER_PROTOTYPE_SOCKS_OUTBOUND)
    /* One bounded handshake buffer per pending TCP open, in addition to relay. */
    unsigned handshake_max=0;
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
    handshake_max=VL_REQUEST_TCP_MAX;
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
    if(!expanded_vless(h) && handshake_max<STEER_DRAFT_SOCKS_HANDSHAKE_MAX)handshake_max=STEER_DRAFT_SOCKS_HANDSHAKE_MAX;
#endif
    if (n == CLIENTS || expanded_vless(h)) {
        /* Reserve for CLIENTS opens, not another N established streams. */
        limits.max_buffers += CLIENTS;
        limits.max_bytes += CLIENTS*(handshake_max+256ULL);
    }
#endif
#ifdef STEER_LAB_SOCKS_B2
    const unsigned udp_buffers = 2*STEER_LAB_SOCKS_ASSOCIATIONS*STEER_LAB_SOCKS_TARGETS;
    limits.max_buffers += udp_buffers;
    limits.max_bytes += (uint64_t)udp_buffers*(STEER_LAB_SOCKS_UDP_PAYLOAD+256u);
    if (!h->socks_udp_idle_ms) h->socks_udp_idle_ms=30000;
#endif
    h->control_fd = -1;
    h->writer.wake = -1;
    for (i = 0; i < LISTENERS; ++i) h->listeners[i].fd = -1;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->socks_vpn.named_vless_tls){
        /* Shared buffer domain. Allow for private TLS contexts still draining
         * after public release in BOTH generations, plus upper handshake buffers. */
        unsigned contexts=VERIFIED_GENERATIONS*VERIFIED_CLIENTS;
        slots=VERIFIED_CLIENTS;
        limits=steer_draft_prototype_buffer_limits(VERIFIED_CLIENTS,h->chunk,0);
        limits.max_buffers+=3*contexts;
        limits.max_bytes+=contexts*(2*(16384+256ULL)+VL_REQUEST_TCP_MAX+256ULL);
    }
#endif
    if (!steer_client_slots_init(&h->slots, slots)) return 0;
    h->clients = n == CLIENTS ? clients : calloc(n, sizeof(*clients));
    if (!h->clients) return 0;
    h->buffer_api = steer_draft_buffers_api();
    if (!h->loop || steer_draft_buffers_create(&limits, NULL, &h->buffers).code) return 0;
    if (steer_draft_stream_runtime_create(h->loop, h->buffers, 2*n, 2*n,
                                        2*n*h->chunk, &h->runtime).code) return 0;
    h->work = loop_timer_new(h->loop, work, h);
    if (!h->work) return 0;
    if (steer_draft_backend_runtime_create(h->loop, 2*n, 2*n + 2*CLIENTS,
                                          2*n*h->chunk, &h->backend_runtime).code) return 0;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->socks_vpn.named_vless_tls){
        const struct steer_draft_host_worker_limits wl={1,4,65536,131072};
        if(steer_draft_host_worker_create(h->loop,&wl,&h->tls_worker).code)return 0;
        /* Fresh owner-local service, no previous registration. */
        if(steer_draft_host_worker_on_drained(h->tls_worker,tls_worker_drained,h).code)abort();
    }
#endif
    return 1;
}
static int initialize_cli(struct host *h, struct client *clients)
{
    if (!initialize_host(h, clients, loop_new())) return 0;
    (void)loop_signal(h->loop, SIGTERM, stop_signal, h);
    (void)loop_signal(h->loop, SIGINT, stop_signal, h);
    return 1;
}
static void close_listener(struct host *h, struct listener *listener)
{
#ifdef STEER_PROTOTYPE_HY2
    if(listener->hy2) {
        steer_draft_hy2_stop(listener->hy2);
        if(!steer_draft_hy2_destroy(listener->hy2)) { listener->hy2=NULL;listener->retiring=0; }
        else if(h->work)loop_timer_set(h->work,0);
    }
#endif
    if (listener->fd >= 0) {
        loop_fd_del(h->loop, listener->fd); close(listener->fd); listener->fd = -1;
    }
    listener->active = 0;
}
static int listener_bound(const struct listener *listener) {
#ifdef STEER_PROTOTYPE_HY2
    if(listener->hy2)return 1;
#endif
    return listener->fd>=0;
}
static int same_transport(const struct steer_prototype_listener *a,const struct steer_prototype_listener *b) {
    return (a->protocol==STEER_PROTOTYPE_HYSTERIA2)==(b->protocol==STEER_PROTOTYPE_HYSTERIA2);
}
#ifdef STEER_PROTOTYPE_HY2
static int hy2_authenticate(void *user,struct steer_pv1_span inbound,const uint8_t *token,size_t n,char principal[65],uint64_t *epoch) {
    struct listener *l=user;unsigned difference=0;
    if(!l->active||l->host->stopping||inbound.len!=strlen(l->spec.id)||memcmp(inbound.data,l->spec.id,inbound.len)||n!=l->identity.token_length)return 0;
    for(size_t i=0;i<n;i++)difference|=token[i]^(uint8_t)l->identity.token[i];
    if(difference)return 0;
    strcpy(principal,l->identity.principal);*epoch=l->admission_epoch;return 1;
}
static struct steer_pv1_error hy2_acquire(void *user,struct steer_pv1_span inbound,struct steer_pv1_span principal,uint64_t epoch,struct steer_draft_route_lease *lease) {
    struct listener *l=user;struct host *h=l->host;
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->wg_fenced)return (struct steer_pv1_error){STEER_PV1_POLICY_DENIED,0};
#endif
    if(!l->active||h->stopping||epoch!=l->admission_epoch||!h->current||
       inbound.len!=strlen(l->spec.id)||memcmp(inbound.data,l->spec.id,inbound.len)||
       principal.len!=strlen(l->identity.principal)||memcmp(principal.data,l->identity.principal,principal.len))
        return (struct steer_pv1_error){STEER_PV1_POLICY_DENIED,0};
    if(h->current->references==UINT_MAX)return (struct steer_pv1_error){STEER_PV1_RESOURCE_EXHAUSTED,0};
    h->current->references++;
    *lease=(struct steer_draft_route_lease){h->current->routes,h->current->number,h->current,h->current->streams};
    return (struct steer_pv1_error){0,0};
}
static void hy2_release(void *user,struct steer_draft_route_lease *lease) {
    struct listener *l=user;struct generation *g=lease->handle;
    if(!g||!g->references)abort();
    g->references--;memset(lease,0,sizeof *lease);loop_timer_set(l->host->work,0);
}
static struct steer_pv1_error hy2_datagram_acquire(void *user,struct steer_pv1_span inbound,struct steer_pv1_span principal,
    uint64_t epoch,struct steer_draft_hy2_datagram_binding *out){
    struct listener *listener=user;struct steer_draft_route_lease lease={0};
    struct steer_pv1_error error=hy2_acquire(user,inbound,principal,epoch,&lease);if(error.code)return error;
    struct generation *g=lease.handle;
    /* Consult the admitted generation, not the reusable socket's old spec. */
    int allowed=0;
    for(uint32_t i=0;i<g->config->listener_count;i++){
        const struct steer_prototype_listener *spec=&g->config->listeners[i];
        if(strlen(spec->id)==inbound.len&&!memcmp(spec->id,inbound.data,inbound.len)){
            allowed=spec->protocol==STEER_PROTOTYPE_HYSTERIA2&&!spec->datagram_disabled;
            break;
        }
    }
    if(!allowed){hy2_release(user,&lease);return (struct steer_pv1_error){STEER_PV1_POLICY_DENIED,0};}
    error=steer_draft_binding_admit(g->datagram_binding,g->number,STEER_PV1_FLOW_DATAGRAM);
    if(error.code){hy2_release(user,&lease);return error;}
    *out=(struct steer_draft_hy2_datagram_binding){steer_draft_datagram_router_api(),g->datagrams,g,g->number};
    (void)listener;return (struct steer_pv1_error){0,0};
}
static void hy2_datagram_release(void *user,struct steer_draft_hy2_datagram_binding *binding){
    struct listener *listener=user;struct generation *g=binding->lease;
    if(!g||!g->references||steer_draft_binding_unpin(g->datagram_binding).code)abort();
    g->references--;memset(binding,0,sizeof *binding);loop_timer_set(listener->host->work,0);
}
static int bind_hy2(struct host *h,struct listener *listener,struct qc_server_tls *tls) {
    if(!tls||h->next_admission_epoch==UINT64_MAX)return 0;
    listener->admission_epoch=++h->next_admission_epoch;
    struct steer_draft_hy2_datagram_services datagrams={h->loop,h->buffers,&h->datagram_budget,listener,hy2_datagram_acquire,hy2_datagram_release};
    struct steer_draft_inbound_services services={h->loop,h->buffers,h->runtime,listener,hy2_authenticate,hy2_acquire,hy2_release,&datagrams};
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->linked_wg&&listener->spec.datagram_disabled)services.datagrams=NULL;
#endif
    struct steer_draft_hy2_config cfg={.inbound_id=listener->spec.id,.max_flows=CLIENTS,.start_paused=1,
        .endpoint={.max_connections=8,.prepared_tls=tls,.server={.bind_host=listener->spec.address,.port=listener->spec.port,.alpn="h3"}}};
    int result=steer_draft_hy2_open(&cfg,&services,&listener->hy2);
    if(result)return 0;
    listener->spec.port=steer_draft_hy2_port(listener->hy2);return 1;
}
static void retire_listener(struct host *h,struct listener *listener) {
    if(listener->hy2&&!h->stopping) {
        listener->active=0;
        if(!listener->retiring) {
            listener->retiring=1;listener->drain_deadline=(uint64_t)loop_now_ms()+HY2_DRAIN_MS;
            steer_draft_hy2_retire(listener->hy2,listener->drain_deadline);
        }
        loop_timer_set(h->work,100);return;
    }
    close_listener(h,listener);
}
static int reap_hy2_listeners(struct host *h) {
    int pending=0;
    for(unsigned i=0;i<LISTENERS;i++) {
        struct listener *l=&h->listeners[i];
        if(!l->hy2||(!h->stopping&&!l->retiring))continue;
        if(h->stopping)steer_draft_hy2_stop(l->hy2);
        if(!steer_draft_hy2_connections(l->hy2)&&!steer_draft_hy2_flows(l->hy2)) {
            steer_draft_hy2_stop(l->hy2);
            if(!steer_draft_hy2_destroy(l->hy2)) { l->hy2=NULL;l->retiring=0;continue; }
        }
        pending=1;
    }
    if(pending)loop_timer_set(h->work,100);
    return pending;
}
#endif
struct qc_server_tls;
static int bind_listener(struct host *h, struct listener *listener,struct qc_server_tls *tls)
{
    struct sockaddr_storage address;
    socklen_t length;
    int family, reuse = 1;
    memset(&address, 0, sizeof(address)); listener->host = h;
    if(listener->spec.protocol==STEER_PROTOTYPE_HYSTERIA2) {
#ifdef STEER_PROTOTYPE_HY2
        return bind_hy2(h,listener,tls);
#else
        (void)tls;
        return 0;
#endif
    }
    if (strchr(listener->spec.address, ':')) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&address;
        family = AF_INET6; length = sizeof(*a); a->sin6_family = AF_INET6;
        a->sin6_port = htons(listener->spec.port);
        if (inet_pton(AF_INET6, listener->spec.address, &a->sin6_addr) != 1) return 0;
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *)&address;
        family = AF_INET; length = sizeof(*a); a->sin_family = AF_INET;
        a->sin_port = htons(listener->spec.port);
        if (inet_pton(AF_INET, listener->spec.address, &a->sin_addr) != 1) return 0;
    }
    listener->fd = socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listener->fd < 0 || setsockopt(listener->fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) ||
        (family == AF_INET6 && setsockopt(listener->fd, IPPROTO_IPV6, IPV6_V6ONLY, &reuse, sizeof(reuse))) ||
        bind(listener->fd, (struct sockaddr *)&address, length) ||
        listen(listener->fd, CLIENTS) || getsockname(listener->fd, (struct sockaddr *)&address, &length) ||
        loop_fd_add(h->loop, listener->fd, EPOLLIN, accept_clients, listener)) {
        close_listener(h, listener); return 0;
    }
    listener->spec.port = family == AF_INET ? ntohs(((struct sockaddr_in *)&address)->sin_port) :
                                            ntohs(((struct sockaddr_in6 *)&address)->sin6_port);
    return 1;
}
#ifdef STEER_PROTOTYPE_WG_NETNS
static int wg_generation_ready(const struct generation *g){
    if(!g||!g->wg_stream)return 1;
    uint64_t now=steer_nl_now_ns();
    return now&&!steer_draft_wg_stream_verify(g->wg_stream,now+50000000u);
}
#endif
static void cleanup_host(struct host *h)
{
    unsigned i;
    if (h->control_fd >= 0) {
        loop_fd_del(h->loop, h->control_fd); close(h->control_fd); h->control_fd = -1;
    }
    if (h->controls) {
        for (i = 0; i < CONTROLS; ++i) close_control(&h->controls[i]);
        free(h->controls); h->controls = NULL;
    }
    if (h->control_path[0]) unlink(h->control_path);
    stop_writer(h);
    steer_prototype_prepare_join_destroy(h->preparer);h->preparer=NULL;
    for (i = 0; i < LISTENERS; ++i) close_listener(h, &h->listeners[i]);
    /* Startup rollback may retire a prepared binding before the first loop
     * dispatch. Its deferred finalizer still owns generation storage. */
    h->current = NULL;
    unsigned pending = 0;
    for (i = 0; i < GENERATIONS; ++i) pending += !destroy_generation(&h->generations[i]);
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    pending+=h->tls_worker!=NULL; /* including bootstrap rejection before first binding */
#endif
    if (pending && h->work) {
        h->stopping = 1; loop_timer_set(h->work, 0);
        (void)loop_run(h->loop);
    }
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->tls_worker)abort(); /* never tear down a live borrowed owner loop */
#endif
    loop_timer_free(h->work);
    if (h->resolver && steer_draft_resolver_destroy(h->resolver).code) abort();
    if (h->store && steer_prototype_store_close(h->store).code) abort();
    if (h->backend_runtime && steer_draft_backend_runtime_destroy(h->backend_runtime).code) abort();
    if (h->runtime && steer_draft_stream_runtime_destroy(h->runtime).code) abort();
    if (h->buffers && steer_draft_buffers_destroy(h->buffers).code) abort();
    if (h->client_limit > CLIENTS) free(h->clients);
    free(h->selected_document);
}
#ifdef STEER_LAB_SOCKS_B2
static int initialize_resolver(struct host *);
static int socks_options(struct host *h)
{
    const char *address = getenv("STEER_LAB_SOCKS_UPSTREAM");
    const char *port = getenv("STEER_LAB_SOCKS_UPSTREAM_PORT");
    const char *idle = getenv("STEER_LAB_SOCKS_UDP_IDLE_MS");
    const char *stats = getenv("STEER_LAB_SOCKS_STATS");
    h->socks_stats=stats&&!strcmp(stats,"1");
    struct steer_lab_socks_upstream *up = &h->upstream;
    char *end;
    up->user=getenv("STEER_LAB_SOCKS_UPSTREAM_USER");
    up->password=getenv("STEER_LAB_SOCKS_UPSTREAM_PASSWORD");
    if (idle) {
        unsigned long value=strtoul(idle,&end,10);
        if (!*idle||*end||value<25||value>30000) return 0;
        h->socks_udp_idle_ms=(unsigned)value;
    }
    if (!address&&!port&&!up->user&&!up->password) return 1;
    if (!address||!port||(!!up->user!=!!up->password)) return 0;
    if (up->user&&(!*up->user||!*up->password||strlen(up->user)>255||strlen(up->password)>255)) return 0;
    if (inet_pton(AF_INET,address,up->server.bytes)==1) { up->server.type=1; up->server.length=4; }
    else if (inet_pton(AF_INET6,address,up->server.bytes)==1) { up->server.type=4; up->server.length=16; }
    else return 0;
    unsigned long value=strtoul(port,&end,10);
    if (!*port||*end||!value||value>65535) return 0;
    up->server.port=(uint16_t)value;
    return 1;
}
#endif
#ifdef STEER_LAB_VLESS_D1
/* A single prevalidated replacement. No file IO, allocation or parser on
 * the loop during publication. The listener and its fd survive the switch. */
static void lab_rotate(struct loop *l, int signo, void *arg)
{
    struct host *h = arg;
    struct generation *next = h->generations+1;
    (void)l; (void)signo;
    if (h->stopping || !next->preparing) return;
    memcpy(h->listeners[0].identity.uuid,h->next_uuid,16);
    h->current = next;
    next->preparing = 0;
    for (unsigned i = 0; i < h->client_limit; ++i) {
        struct client *c = h->clients+i;
        if (c->live && c->generation != next && c->phase == HANDSHAKE) close_client(c);
    }
    reap_generations(h);
}
/* Explicit local fixture. No DNS traffic and no ambient NSS dependency. */
static void lab_resolve(void *arg, const char *name, uint16_t port, struct steer_draft_resolve_result *out)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    (void)arg;
    memset(out, 0, sizeof(*out));
    if (strcmp(name, "destination.test")) { out->code = STEER_PV1_POLICY_DENIED; return; }
    memcpy(out->addresses, &addr, sizeof(addr));
    out->count = 1;
}
#endif
int steer_lab_loopback_main(int argc, char **argv, int vless)
{
    struct host h = {0}; struct client clients[CLIENTS] = {{0}};
    struct generation *g = &h.generations[0];
    struct listener *listener = &h.listeners[0];
    struct listener_identity identity = {0};
    struct steer_policy_rule rule = {0};
    const char *bind_address = argc > 2 ? argv[2] : "127.0.0.1";
    char *end; unsigned long port = 0; int status = 1;
    if (argc < 2 || argc > 4 || (strcmp(argv[1], "direct") && strcmp(argv[1], "block"))) {
        fprintf(stderr, "usage: %s-loopback direct|block [127.0.0.1|::1] [port]\n", vless ? "vless" : "socks"); return 2;
    }
    if (strcmp(bind_address, "127.0.0.1") && strcmp(bind_address, "::1")) return 2;
    if (argc == 4) {
        errno = 0; port = strtoul(argv[3], &end, 10);
        if (errno || !*argv[3] || *end || port > 65535) return 2;
    }
    identity.vless = vless;
    strcpy(identity.id, vless ? "lab-vless" : "lab-socks");
    strcpy(identity.principal, vless ? "lab-vless-user" : "lab-socks-user");
    if (vless) {
        if (!parse_uuid(getenv("STEER_LAB_UUID"), identity.uuid)) return 2;
    } else {
        identity.user = getenv("STEER_LAB_USER"); identity.password = getenv("STEER_LAB_PASSWORD");
        if (identity.user || identity.password) {
            if (!identity.user || !identity.password) return 2;
            identity.user_length = strlen(identity.user); identity.password_length = strlen(identity.password);
            if (!identity.user_length || identity.user_length > 255 || !identity.password_length || identity.password_length > 255) return 2;
        }
    }
#ifdef STEER_LAB_SOCKS_B2
    if (!vless && !socks_options(&h)) return 2;
    h.standalone_socks=!vless;
#endif
#ifdef STEER_LAB_VLESS_D1
    if (getenv("STEER_LAB_NEXT_UUID") && !parse_uuid(getenv("STEER_LAB_NEXT_UUID"),h.next_uuid)) return 2;
    if (getenv("STEER_LAB_MUX") && (strcmp(getenv("STEER_LAB_MUX"),"1") ||
        getenv("STEER_LAB_VISION"))) return 2;
#endif
#ifdef STEER_LAB_VLESS_TLS
    if (getenv("STEER_LAB_VISION") && strcmp(getenv("STEER_LAB_VISION"),"1")) return 2;
    g->tls_server = steer_lab_tls_server_create(getenv("STEER_LAB_CERT"), getenv("STEER_LAB_KEY"));
    if (!g->tls_server) return 2;
#elif defined(STEER_LAB_VLESS_D1)
    if (getenv("STEER_LAB_VISION") || getenv("STEER_LAB_REALITY_KEY") ||
        getenv("STEER_LAB_REALITY_ID") || getenv("STEER_LAB_REALITY_SNI") ||
        getenv("STEER_LAB_VENC_KEYS") || getenv("STEER_LAB_VENC_MODE") ||
        getenv("STEER_LAB_VENC_TICKETS")) return 2;
#endif
    if (!initialize_cli(&h, clients)) goto cleanup;
#ifdef STEER_LAB_VLESS_D1
    if (steer_draft_resolver_create(h.loop, 2, 64, lab_resolve, NULL, &h.resolver).code) goto cleanup;
#endif
#ifdef STEER_LAB_SOCKS_B2
    if (!vless && !initialize_resolver(&h)) goto cleanup;
#endif
    g->number = 1;
    rule.id.data = (const uint8_t *)"lab-entry"; rule.id.len = 9;
    rule.inbound.data = (const uint8_t *)identity.id; rule.inbound.len = (uint32_t)strlen(identity.id);
    if (vless || identity.user) {
        rule.principal.data = (const uint8_t *)identity.principal; rule.principal.len = (uint32_t)strlen(identity.principal);
    }
    rule.action = !strcmp(argv[1], "block") ? STEER_POLICY_BLOCK : STEER_POLICY_DIRECT;
    if (steer_policy_compile(1, &rule, 1, STEER_POLICY_BLOCK, &g->policy).code) goto cleanup;
    if (steer_draft_routes_create(h.loop, h.runtime, 1, CLIENTS, steer_policy_route, g->policy, &g->routes).code) goto cleanup;
    if (!prepare_stream_routes(&h, g, NULL)) goto cleanup;
#ifdef STEER_LAB_VLESS_D1
    if (getenv("STEER_LAB_NEXT_UUID")) {
        struct generation *next = h.generations+1;
        next->preparing = 1; next->number = 2;
#ifdef STEER_LAB_VLESS_TLS
        next->tls_server = steer_lab_tls_server_create(getenv("STEER_LAB_CERT"),getenv("STEER_LAB_KEY"));
        if (!next->tls_server) goto cleanup;
#endif
        if (steer_policy_compile(2,&rule,1,STEER_POLICY_BLOCK,&next->policy).code ||
            steer_draft_routes_create(h.loop,h.runtime,2,CLIENTS,steer_policy_route,
                                      next->policy,&next->routes).code ||
            !prepare_stream_routes(&h,next,NULL) ||
            loop_signal(h.loop,SIGHUP,lab_rotate,&h)) goto cleanup;
    }
#endif
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_SOCKS_B2)
    if (!prepare_datagram_routes(&h, g, NULL)) goto cleanup;
#endif
    listener->identity = identity;
    strcpy(listener->spec.id, identity.id); strcpy(listener->spec.address, bind_address);
    listener->spec.port = (uint16_t)port;
    listener->spec.protocol = vless ? STEER_PROTOTYPE_VLESS : STEER_PROTOTYPE_SOCKS;
    prepare_socks(g, 0, listener);
    if (!bind_listener(&h, listener,NULL)) goto cleanup;
    h.current = g; listener->active = 1;
    set_socks_admission(g, 1);
    printf("PORT %u\n", listener->spec.port); fflush(stdout);
    status = loop_run(h.loop);
cleanup:
    cleanup_host(&h);
    loop_free(h.loop);
#ifdef STEER_LAB_SOCKS_B2
    if (!status && h.socks_stats) fprintf(stderr,"SOCKS UDP drops fragments=%llu invalid=%llu oversized=%llu policy=%llu busy=%llu\n",
        (unsigned long long)h.socks_drops.fragments,(unsigned long long)h.socks_drops.invalid,
        (unsigned long long)h.socks_drops.oversized,(unsigned long long)h.socks_drops.policy,
        (unsigned long long)h.socks_drops.busy);
#endif
    return status;
}
static int resolve_identity(const struct steer_prototype_listener *spec, struct listener_identity *identity)
{
    memset(identity, 0, sizeof(*identity));
    identity->vless = spec->protocol == STEER_PROTOTYPE_VLESS;
    strcpy(identity->id, spec->id); strcpy(identity->principal, spec->principal_id);
    if (spec->auth == STEER_PROTOTYPE_AUTH_UUID)
        return parse_uuid(getenv(spec->uuid_ref + 4), identity->uuid);
    if (spec->auth == STEER_PROTOTYPE_AUTH_USERPASS) {
        identity->user = getenv(spec->username_ref + 4);
        identity->password = getenv(spec->password_ref + 4);
        if (!identity->user || !identity->password) return 0;
        identity->user_length = strlen(identity->user); identity->password_length = strlen(identity->password);
        return identity->user_length && identity->user_length <= 255 &&
               identity->password_length && identity->password_length <= 255;
    }
    if(spec->auth==STEER_PROTOTYPE_AUTH_PASSWORD&&spec->protocol==STEER_PROTOTYPE_HYSTERIA2) {
        identity->token=getenv(spec->password_ref+4);
        if(!identity->token)return 0;
        identity->token_length=strlen(identity->token);
        return identity->token_length&&identity->token_length<=1024;
    }
    return !identity->vless && spec->auth == STEER_PROTOTYPE_AUTH_NONE;
}
static int same_listener(const struct steer_prototype_listener *a, const struct steer_prototype_listener *b)
{
    return a->port == b->port && a->protocol == b->protocol && a->auth == b->auth &&
        !strcmp(a->id, b->id) && !strcmp(a->address, b->address) &&
        !strcmp(a->principal_id, b->principal_id) && !strcmp(a->username_ref, b->username_ref) &&
        !strcmp(a->password_ref, b->password_ref) && !strcmp(a->uuid_ref, b->uuid_ref)&&
        !strcmp(a->certificate_ref,b->certificate_ref)&&!strcmp(a->private_key_ref,b->private_key_ref);
}
static int same_identity(const struct listener_identity *a,const struct listener_identity *b) {
    return a->user_length==b->user_length&&a->password_length==b->password_length&&a->token_length==b->token_length&&
        (!a->user_length||!memcmp(a->user,b->user,a->user_length))&&
        (!a->password_length||!memcmp(a->password,b->password,a->password_length))&&
        (!a->token_length||!memcmp(a->token,b->token,a->token_length))&&
        !memcmp(a->uuid,b->uuid,sizeof a->uuid)&&!memcmp(a->certificate_hash,b->certificate_hash,32)&&
        !memcmp(a->private_key_hash,b->private_key_hash,32);
}
/* No callbacks interleave preparation/publication: one owning loop shard.
 * New sockets are closed on failure; old listeners and generation stay live. */
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
static int credential_span(const char *reference,struct steer_pv1_span *out)
{
    const char *value=getenv(reference+4);
    size_t length=value?strnlen(value,256):0;
    if(!length||length>255)return 0;
    *out=(struct steer_pv1_span){(const uint8_t *)value,(uint32_t)length};
    return 1;
}
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
#ifdef STEER_PROTOTYPE_INBOUND_PAUSE
static int inbound_pause_open(void *ctx,const struct steer_draft_wg_guard_record *r,uint64_t d,uint32_t *state){
    const char *pause=getenv("STEER_TEST_INBOUND_PAUSE");
    const char *entered=getenv("STEER_TEST_INBOUND_ENTERED");
    if(pause&&entered){
        int fd=open(entered,O_WRONLY|O_CREAT|O_CLOEXEC,0600);
        if(fd>=0)close(fd);
        while(!access(pause,F_OK))usleep(10000);
    }
    return steer_draft_wg_linux_guard_barrier_open(ctx,r,d,state);
}
#endif
#ifdef STEER_PROTOTYPE_INBOUND_FAULT
static int inbound_fault_guard(void *ctx,const struct steer_draft_wg_guard_record *r,int publish,
    uint64_t d,uint32_t *effect,uint64_t *handle){
    int rc=steer_draft_wg_linux_guard_backend.guard(ctx,r,publish,d,effect,handle);
    return publish&&!rc&&*effect==STEER_PV1_DEVICE_CHANGED?EIO:rc;
}
#endif
static uint64_t inbound_deadline(void){
    uint64_t now=steer_nl_now_ns();
    return now?now+8000000000u:0;
}
static int inbound_verify_none(void *ctx,const struct steer_draft_wg_guard_record *record,uint64_t d){
    (void)ctx;(void)record;(void)d;return EPROTO;
}
static struct steer_draft_wg_revision inbound_revision(const struct steer_prototype_config *config){
    struct steer_draft_wg_revision r={.generation=config->generation,.without_wg=!config->wg_inbound_validate};
    static const char domain[]="steer linked spec v3: inbound device";
    uint8_t digest[32];b3_hash(digest,config->document_json,config->document_length);
    b3_derive_key(r.digest,32,domain,sizeof(domain)-1,digest,sizeof digest);
    return r;
}
static int inbound_prepare_slot(struct host *h,struct prepared *prepared,const struct awg_secrets *keys){
    const struct steer_prototype_config *cfg=prepared->generation->config;
    const struct steer_linked_wg_config *wg=cfg->wg_inbound_validate;
    struct steer_draft_wg_revision selected=inbound_revision(cfg);
    struct steer_draft_wg_tx tx={.transaction=cfg->generation,.generation=cfg->generation,.instance=cfg->generation};
    memcpy(tx.plan_digest,selected.digest,sizeof tx.plan_digest);
    struct steer_draft_wg_candidate candidate={.config=&wg->cfg.kernel,.keys=keys};
    uint64_t deadline=inbound_deadline();
    int rc=steer_draft_wg_linux_link_prepare(h->inbound_guard.link,&tx,deadline,NULL,&candidate.link);
    if(rc)return rc;
    struct steer_draft_kernel_wg_guard_config guard=wg->cfg.guard;
    guard.generation=cfg->generation;
    strcpy(guard.device,candidate.link.physical_name);
    rc=steer_linked_inbound_prepare_closed(&h->inbound,&tx,&candidate,&guard,cfg->policy,deadline);
    if(!rc){prepared->inbound_slot=1;prepared->inbound_choice=selected;}
    return rc;
}
static int inbound_finish_slot(struct host *h,struct prepared *prepared,struct steer_prototype_store_result result){
    if(!prepared->inbound_slot)return 0;
    int removal=prepared->inbound_slot==2;
    prepared->inbound_slot=0;
    if(removal){
        int rc=steer_linked_inbound_finish_removal(&h->inbound,result,&prepared->inbound_choice,
            inbound_deadline(),h->stopping);
        if(h->inbound.barrier_state==STEER_INBOUND_BARRIER_ABSENT)h->inbound_removed=1;
        return rc;
    }
    return h->stopping?
        steer_linked_inbound_finish_closed_shutdown(&h->inbound,result,&prepared->inbound_choice,inbound_verify_none,inbound_deadline()):
        steer_linked_inbound_finish_closed(&h->inbound,result,&prepared->inbound_choice,inbound_verify_none,inbound_deadline());
}
static struct steer_pv1_error inbound_no_rules(void *ctx,const struct steer_policy_rule *rule){
    (void)ctx;(void)rule;return (struct steer_pv1_error){STEER_PV1_UNSUPPORTED,0};
}
#endif
/* The packet-policy visitor preserves DIRECT and lowers named bindings to
 * BLOCK. Check the actual provider kinds separately before using this view. */
static struct steer_pv1_error no_direct_rule(void *ctx, const struct steer_policy_rule *rule)
{
    (void)ctx;
    return (struct steer_pv1_error){rule->action == STEER_POLICY_DIRECT ? STEER_PV1_UNSUPPORTED : STEER_PV1_OK, 0};
}
static int prepare_configuration(struct host *h, const char *document, size_t length,
                                 uint64_t expected, int validate, uint64_t initial_revision,uint32_t initial_format,
                                 struct prepared *prepared_state,struct steer_prototype_prepared_input *inputs)
{
    struct steer_prototype_config *config = NULL;
    struct listener_identity identities[STEER_PROTOTYPE_MAX_LISTENERS];
    struct outbound_credentials credentials[STEER_POLICY_STREAM_BINDINGS_MAX] = {0};
#ifdef STEER_PROTOTYPE_HY2
    struct qc_server_tls *contexts[STEER_PROTOTYPE_MAX_LISTENERS]={0};
#endif
    struct generation *g = NULL;
    unsigned i, j;
    int result = 422;
    uint64_t next = h->current ? h->current->number + 1 : initial_revision;
#ifdef STEER_PROTOTYPE_WG_NETNS
    struct awg_secrets wg_keys={0};
    struct steer_draft_wg_stream *recovered_wg=NULL;
    if(h->linked_wg&&h->current)next=h->wg_next;
#endif
    memset(prepared_state, 0, sizeof(*prepared_state));
    if (!validate && expected != (h->current ? h->current->number : 0)) return 409;
    if(!next)return 422;
    if(inputs) { config=inputs->config;inputs->config=NULL;if(!config)return 422; }
    else if(steer_prototype_config_parse_with_vpn(document,length,next,&h->socks_vpn,&config).code)return 422;
    if(initial_format&&initial_format!=config->format)goto cleanup;
    if (h->client_limit > CLIENTS) {
        if (config->format != STEER_STORE_FORMAT_SPEC_V3 || (!expanded_vless(h) && config->stream_outbound_count) ||
            config->wg || config->wg_inbound_validate) goto cleanup;
        if (expanded_vless(h)) {
            uint32_t fallback;
            for (i = 0; i < config->stream_outbound_count; i++)
                if (config->stream_outbounds[i].protocol != STEER_PROTOTYPE_VLESS) goto cleanup;
            if (steer_policy_visit(config->policy, config->generation, no_direct_rule, NULL, &fallback).code ||
                fallback == STEER_POLICY_DIRECT) goto cleanup;
        }
        for (i = 0; i < config->listener_count; i++)
            if ((config->listeners[i].protocol != STEER_PROTOTYPE_SOCKS &&
                 config->listeners[i].protocol != STEER_PROTOTYPE_VLESS) ||
                config->listeners[i].socks_udp_associate) goto cleanup;
    }
    /* A managed control session must not sidestep its bind policy by applying
     * the legacy developer format, which intentionally supports wildcard. */
    if(h->current&&h->current->config->format==STEER_STORE_FORMAT_SPEC_V3&&
        config->format!=STEER_STORE_FORMAT_SPEC_V3)goto cleanup;
    if (!config->document_json || config->document_length > STEER_PROTOTYPE_CONFIG_MAX_BYTES) goto cleanup;
    if(!validate&&config->generation!=next) { result=409;goto cleanup; }
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(config->wg&&(!h->linked_wg||steer_linked_wg_keys(config->wg,&wg_keys)))goto cleanup;
    /* The validation-only flag must never activate a device; the separate
     * runtime opt-in admits only the first SOCKS-to-SOCKS+DEVICE transition. */
    if(config->wg_inbound_validate&&((!validate&&!h->inbound_runtime)||
       steer_linked_wg_keys(config->wg_inbound_validate,&wg_keys)))goto cleanup;
    if(!validate&&h->inbound_runtime&&!h->current){
        if(config->wg_inbound_validate&&!initial_format)goto cleanup;
        if(config->wg_inbound_validate&&(length!=config->document_length||
            memcmp(document,config->document_json,length)))goto cleanup;
    }
    if(h->inbound_runtime&&h->current){
        int old_wg=h->current->config->wg_inbound_validate!=NULL;
        int new_wg=config->wg_inbound_validate!=NULL;
        uint32_t fallback=0;
        if(old_wg==new_wg||(!old_wg&&h->inbound_removed)||config->format!=STEER_STORE_FORMAT_SPEC_V3||
           config->stream_outbound_count||
           steer_policy_visit(config->policy,config->generation,inbound_no_rules,NULL,&fallback).code||
           fallback!=STEER_POLICY_DIRECT)goto cleanup;
    }
    if(h->inbound_runtime&&h->current&&
       (h->current->config->format!=STEER_STORE_FORMAT_SPEC_V3||
        h->current->config->listener_count!=1||config->listener_count!=1||
        !config->listeners[0].enabled||
        !h->current->config->listeners[0].enabled||
        !same_listener(&h->current->config->listeners[0],&config->listeners[0])))goto cleanup;
    if(!validate&&h->linked_wg&&!wg_generation_ready(h->current)){result=503;goto cleanup;}
    if(h->linked_wg&&!h->current){
        if(config->format!=STEER_STORE_FORMAT_SPEC_V3)goto cleanup;
        if(initial_format&&(length!=config->document_length||memcmp(document,config->document_json,length)))goto cleanup;
        if(!initial_format&&config->generation!=h->wg_next){result=503;goto cleanup;}
    }
#endif
    for (i = 0; i < config->stream_outbound_count; ++i) {
        const struct steer_prototype_stream_outbound *out=&config->stream_outbounds[i];
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
        if(h->socks_vpn.named_vless_tls){
            if(inputs){
                credentials[i].verified=inputs->verified;inputs->verified=NULL;
                if(!credentials[i].verified)goto cleanup;
            }else{
                int rc=steer_prototype_prepare_verified(out,&credentials[i].verified);
                if(rc){result=rc;goto cleanup;}
            }
        }
#endif
        if (out->protocol==STEER_PROTOTYPE_VLESS&&!parse_uuid(getenv(out->uuid_ref+4),credentials[i].uuid))
            goto cleanup;
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
        if (out->protocol==STEER_PROTOTYPE_SOCKS&&out->username_ref[0]&&
            (!credential_span(out->username_ref,&credentials[i].username)||
             !credential_span(out->password_ref,&credentials[i].password)))goto cleanup;
#endif
#ifdef STEER_PROTOTYPE_HY2
        if(out->protocol==STEER_PROTOTYPE_HYSTERIA2) {
            if(inputs) {
                credentials[i].hy2=inputs->hy2_out[i];inputs->hy2_out[i]=NULL;
                if(!credentials[i].hy2)goto cleanup;
                if(out->hy2_datagram) {
                    credentials[i].hy2_udp=inputs->hy2_udp_out[i];inputs->hy2_udp_out[i]=NULL;
                    if(!credentials[i].hy2_udp)goto cleanup;
                }
            }else if(steer_prototype_prepare_hy2_outbound(out,next,&credentials[i].hy2,
                out->hy2_datagram?&credentials[i].hy2_udp:NULL))goto cleanup;
        }
#endif
    }
    for (i = 0; i < config->listener_count; ++i)if(config->listeners[i].enabled) {
#ifndef STEER_PROTOTYPE_HY2
        if(config->listeners[i].protocol==STEER_PROTOTYPE_HYSTERIA2)goto cleanup;
#endif
        if(!resolve_identity(&config->listeners[i],&identities[i]))goto cleanup;
#ifdef STEER_PROTOTYPE_HY2
        if(config->listeners[i].protocol==STEER_PROTOTYPE_HYSTERIA2) {
            if(inputs) {
                contexts[i]=inputs->tls[i];inputs->tls[i]=NULL;if(!contexts[i])goto cleanup;
                memcpy(identities[i].certificate_hash,inputs->certificate_hash[i],32);
                memcpy(identities[i].private_key_hash,inputs->private_key_hash[i],32);
            } else {
                /* Bootstrap only: no packet IO has been dispatched yet. */
                const struct steer_prototype_listener *spec=&config->listeners[i];struct steer_draft_tls_material material;
                if(steer_draft_tls_material_load(getenv(spec->certificate_ref+4),getenv(spec->private_key_ref+4),&material))goto cleanup;
                int error=qcssl_material_sha256(material.certificate,material.certificate_length,identities[i].certificate_hash)||
                    qcssl_material_sha256(material.private_key,material.private_key_length,identities[i].private_key_hash);
                if(!error)error=qc_server_tls_create(material.certificate,material.certificate_length,material.private_key,material.private_key_length,&contexts[i]);
                steer_draft_tls_material_clear(&material);if(error)goto cleanup;
            }
        }
#endif
    }
    if (validate) {
        prepared_state->validation_only=config->wg_inbound_validate!=NULL
#ifdef STEER_PROTOTYPE_WG_NETNS
            &&!h->inbound_runtime
#endif
            ;
        result = 200; goto cleanup;
    }
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->linked_wg&&initial_format&&steer_linked_wg_recover(h->linked_wg,config,&wg_keys,&h->wg_next,&recovered_wg)){
        result=503;goto cleanup;
    }
#endif
    reap_generations(h);
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->linked_wg&&h->wg_retire_error){result=503;goto cleanup;}
#endif
    unsigned slots=GENERATIONS;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->socks_vpn.named_vless_tls)slots=VERIFIED_GENERATIONS;
#endif
    for (i = 0; i < slots; ++i) if (!h->generations[i].number) { g = &h->generations[i]; break; }
    if (!g) { result = 503; goto cleanup; }
    g->number = next; g->preparing = 1;
    g->host=h;
    g->config = config; g->policy = config->policy; config = NULL;
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->linked_wg){
        if(!initial_format){
            if(next==UINT64_MAX){result=503;goto cleanup;}
            h->wg_next=next+1;
        }
        if(g->config->wg){
            if(initial_format){
                g->wg_stream=recovered_wg;recovered_wg=NULL;
                g->wg_staged=1;
            }else if(h->current&&steer_linked_wg_same_device(h->current->config->wg,g->config->wg)){
                int rc=steer_linked_wg_reuse(h->linked_wg,g->config,&wg_keys,h->current->config->wg,h->current->wg_stream,
                    inputs?inputs->deadline_ms*1000000u:0,&g->wg_stream);
                if(rc){result=rc==ESTALE?409:503;goto cleanup;}
                g->wg_staged=1;
            }else{
                for(unsigned k=0;k<GENERATIONS;k++){
                    const struct generation *old=&h->generations[k];
                    if(old==g||!old->config||!old->config->wg)continue;
                    const struct awg_conf *a=&old->config->wg->cfg.kernel,*b=&g->config->wg->cfg.kernel;
                    if(a->listen_port==b->listen_port||!memcmp(a->addr[0].addr,b->addr[0].addr,4)){
                        result=409;goto cleanup;
                    }
                }
                g->wg_staged=1;
                if(steer_linked_wg_stage(h->linked_wg,g->config,&wg_keys,
                    inputs?inputs->deadline_ms*1000000u:0,&g->wg_stream)){
                    result=503;goto cleanup;
                }
            }
        }
    }
#endif
    length = g->config->document_length;
    g->document = malloc(length + 1);
    if (!g->document) { result = 503; goto cleanup; }
    memcpy(g->document, g->config->document_json, length); g->document[length] = 0; g->document_length = length;
    if (steer_draft_routes_create(h->loop, h->runtime, next, CLIENTS,
                                  steer_policy_route, g->policy, &g->routes).code) {
        result = 503; goto cleanup;
    }
    if (h->resolver && steer_draft_routes_use_resolver(g->routes, h->resolver).code) {
        result = 503; goto cleanup;
    }
    if (!prepare_stream_routes(h, g, credentials)) { result = 503; goto cleanup; }
#if defined(STEER_PROTOTYPE_HY2) || defined(STEER_LAB_SOCKS_B2)
    if (admission_limit(h) == CLIENTS && !prepare_datagram_routes(h, g, credentials)) { result = 503; goto cleanup; }
#endif
    for (i = 0; i < g->config->listener_count; ++i) {
        const struct steer_prototype_listener *spec = &g->config->listeners[i];
        struct listener *listener = NULL;
        if (!spec->enabled) continue;
        for (j = 0; j < LISTENERS; ++j) if (listener_bound(&h->listeners[j])&&h->listeners[j].active&&
            same_listener(&h->listeners[j].spec, spec)&&same_identity(&h->listeners[j].identity,&identities[i])
#ifdef STEER_PROTOTYPE_WG_NETNS
            &&(!h->linked_wg||h->listeners[j].spec.datagram_disabled==spec->datagram_disabled)
#endif
        ) {
            listener = &h->listeners[j]; prepared_state->keep[j] = 1; break;
        }
        if (listener) continue;
        /* Changing a live endpoint's protocol/auth/ID requires disable then
         * create. No SO_REUSEPORT split or nontransactional close/rebind. */
        for (j = 0; j < LISTENERS; ++j) if (listener_bound(&h->listeners[j])&&same_transport(&h->listeners[j].spec,spec)&&
            h->listeners[j].spec.port == spec->port && !strcmp(h->listeners[j].spec.address, spec->address)) goto cleanup;
        for (j = 0; j < LISTENERS; ++j) if (!listener_bound(&h->listeners[j])) { listener = &h->listeners[j]; break; }
        if (!listener) { result = 503; goto cleanup; }
        listener->spec = *spec; listener->identity = identities[i]; listener->active = 0;
        struct qc_server_tls *tls=NULL;
#ifdef STEER_PROTOTYPE_HY2
        tls=contexts[i];
#endif
        if (!bind_listener(h, listener,tls)) goto cleanup;
        prepared_state->keep[j] = prepared_state->created[j] = 1;
    }
    for (i = 0; i < LISTENERS; ++i)
        if (prepared_state->keep[i]) prepare_socks(g, i, &h->listeners[i]);
    prepared_state->generation = g;
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->inbound_runtime&&g->config->wg_inbound_validate&&!initial_format){
        if(inbound_prepare_slot(h,prepared_state,&wg_keys)){
            h->split_fenced=1;prepared_state->generation=NULL;result=503;goto cleanup;
        }
    }
    if(h->inbound_runtime&&h->current&&h->current->config->wg_inbound_validate&&!g->config->wg_inbound_validate){
        prepared_state->inbound_choice=inbound_revision(g->config);
        if(steer_linked_inbound_prepare_removal(&h->inbound,&prepared_state->inbound_choice,inbound_deadline())){
            h->split_fenced=1;prepared_state->generation=NULL;result=503;goto cleanup;
        }
        prepared_state->inbound_slot=2;
    }
#endif
    g = NULL; result = 200;
cleanup:
#ifdef STEER_PROTOTYPE_WG_NETNS
    awg_secrets_wipe(&wg_keys);
    steer_draft_wg_stream_destroy(recovered_wg);
#endif
#ifdef STEER_PROTOTYPE_HY2
    for(i=0;i<STEER_POLICY_STREAM_BINDINGS_MAX;i++) {
        (void)steer_hy2_profile_destroy(credentials[i].hy2);
        (void)steer_hy2_profile_destroy(credentials[i].hy2_udp);
    }
    for(i=0;i<STEER_PROTOTYPE_MAX_LISTENERS;i++)qc_server_tls_release(contexts[i]);
#endif
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    steer_draft_named_tls_discard(credentials[0].verified);
#endif
    explicit_bzero(credentials, sizeof credentials);
    if (result != 200) for (i = 0; i < LISTENERS; ++i) if (prepared_state->created[i]) close_listener(h, &h->listeners[i]);
    if (g) destroy_generation(g);
    steer_prototype_config_destroy(config);
    return result;
}
static void discard_prepared(struct host *h, struct prepared *prepared)
{
    unsigned i;
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(prepared->inbound_slot){
        struct steer_prototype_store_result not_renamed={{0,0},STEER_PROTOTYPE_STORE_NOT_RENAMED};
        (void)inbound_finish_slot(h,prepared,not_renamed);
        if(h->inbound.fenced)h->split_fenced=1;
    }
#endif
    for (i = 0; i < LISTENERS; ++i) if (prepared->created[i]) close_listener(h, &h->listeners[i]);
    if (prepared->generation) destroy_generation(prepared->generation);
    memset(prepared, 0, sizeof(*prepared));
}
/* All fallible runtime work completed before disk rename. Only pointer/state
 * publication and closing old admission descriptors remain after commit. */
static void publish_prepared(struct host *h, struct prepared *prepared)
{
    unsigned i;
#ifdef STEER_PROTOTYPE_SOCKS_UDP
    for(i=0;i<h->client_limit;i++)
        if(h->clients[i].live && h->clients[i].udp && h->clients[i].generation==h->current)
            close_client(&h->clients[i]);
#endif
    set_socks_admission(h->current, 0);
    for (i = 0; i < LISTENERS; ++i) {
        if (!prepared->keep[i] || h->stopping) {
#ifdef STEER_PROTOTYPE_HY2
            retire_listener(h,&h->listeners[i]);
#else
            close_listener(h,&h->listeners[i]);
#endif
        } else {
            h->listeners[i].active = 1;
#ifdef STEER_PROTOTYPE_HY2
            if(h->listeners[i].hy2)steer_draft_hy2_activate(h->listeners[i].hy2);
#endif
        }
    }
#ifdef STEER_PROTOTYPE_HY2
    retire_hy2_outbounds(h->current);
    if(h->current)retire_datagram_generation(h->current);
#endif
    h->current = prepared->generation; h->current->preparing = 0;
    set_socks_admission(h->current, !h->stopping);
    prepared->generation = NULL;
    reap_generations(h);
}
static int configure_initial(struct host *h,const char *document,size_t length,
                             uint64_t revision,uint32_t format)
{
    struct prepared prepared;
    int result = prepare_configuration(h,document,length,0,0,revision,format,&prepared,NULL);
    if (result == 200) publish_prepared(h, &prepared);
    return result;
}
static int initialize_resolver(struct host *h)
{
    return !steer_draft_resolver_create(h->loop, 2, 64, NULL, NULL, &h->resolver).code;
}
struct steer_lab_runtime *steer_lab_runtime_create(struct loop *loop, const char *document, size_t length)
{
    if (!loop || !document || !length) return NULL;
    struct steer_lab_runtime *runtime = calloc(1, sizeof(*runtime));
    if (!runtime) return NULL;
    struct host *h = &runtime->host;
    if (!initialize_host(h, runtime->clients, loop) || !initialize_resolver(h) ||
        configure_initial(h, document, length, 1, 0) != 200) {
        cleanup_host(h);
        free(runtime);
        return NULL;
    }
    return runtime;
}
static unsigned pending_io(const struct host *h, int relay_reads_only)
{
    unsigned pending = 0;
    for (unsigned i = 0; i < h->client_limit; ++i) if (h->clients[i].live) {
        const struct direction *d = h->clients[i].directions;
        if (relay_reads_only && h->clients[i].phase != RELAY) continue;
        for (unsigned j = 0; j < 2; ++j)
            pending += d[j].pending && !d[j].completed &&
                (!relay_reads_only || (!d[j].writing && !d[j].finishing));
    }
    return pending;
}
unsigned steer_lab_runtime_pending_reads(const struct steer_lab_runtime *runtime)
{
    return pending_io(&runtime->host, 1);
}
unsigned steer_lab_runtime_stop(struct steer_lab_runtime *runtime)
{
    struct host *h = &runtime->host;
    if (h->stopping) return 0;
    unsigned pending = pending_io(h, 0);
    stop_host(h);
    return pending;
}
void steer_lab_runtime_destroy(struct steer_lab_runtime *runtime)
{
    if (!runtime) return;
    if (runtime->host.live || runtime->host.current) abort(); /* stop and drain first */
    cleanup_host(&runtime->host);
    free(runtime);
}
static size_t status_json(struct host *h, char *out, size_t capacity)
{
    size_t used;
    unsigned i, count = 0;
    unsigned retained=0;for(i=0;i<GENERATIONS;i++)retained+=h->generations[i].number!=0;
    unsigned active_clients=h->live;
    int ready=1;
#ifdef STEER_PROTOTYPE_WG_NETNS
    ready=!h->wg_fenced&&wg_generation_ready(h->current);
    if(h->inbound_runtime&&h->inbound.removal_stage)ready=0;
    if(h->inbound_runtime&&h->current&&h->current->config->wg_inbound_validate&&
       h->inbound.barrier_state!=STEER_INBOUND_BARRIER_OPEN)ready=0;
    if(ready&&h->inbound_runtime&&h->current&&h->current->config->wg_inbound_validate&&
       !h->split_fenced&&!h->inbound.staged){
        struct steer_prototype_config *cfg=h->current->config;
        struct steer_draft_kernel_wg_guard_config guard=cfg->wg_inbound_validate->cfg.guard;
        guard.generation=cfg->generation;
        struct steer_linked_inbound_recovery check={.guard=h->inbound_guard,.revision=inbound_revision(cfg),
            .inbound=&guard,.policy=cfg->policy,.wireguard=&cfg->wg_inbound_validate->cfg.kernel};
        uint64_t now=steer_nl_now_ns();
        if(!now||steer_linked_inbound_verify_up(&check,&h->inbound.candidate.guard,now+50000000u))ready=0;
    }
#endif
    if(h->experimental_durable_split&&h->split_fenced)ready=0;
#ifdef STEER_PROTOTYPE_HY2
    for(i=0;i<LISTENERS;i++)if(h->listeners[i].hy2)active_clients+=(unsigned)steer_draft_hy2_flows(h->listeners[i].hy2);
#endif
    char revision[32];
    if(h->experimental_durable_split&&h->durability_uncertain)strcpy(revision,"null");
    else snprintf(revision,sizeof revision,"%llu",(unsigned long long)(h->selected_document?h->selected_revision:h->current->number));
    int n = snprintf(out, capacity, "{\"prototype\":\"steer-linux-v1\",\"generation\":%llu,\"revision\":%s,\"runtimeReady\":%s,\"persistence\":%s,\"durability_uncertain\":%s,\"activeClients\":%u,\"tcpClientLimit\":%u,\"retainedGenerations\":%u,\"listeners\":[",
        (unsigned long long)h->current->number, revision,
        ready?"true":"false",h->store ? "true" : "false", h->durability_uncertain ? "true" : "false", active_clients,admission_limit(h),retained);
    if (n < 0 || (size_t)n >= capacity) return 0;
    used = (size_t)n;
    for (i = 0; i < LISTENERS; ++i) if (listener_bound(&h->listeners[i]) && h->listeners[i].active) {
        const struct listener *listener = &h->listeners[i];
        n = snprintf(out + used, capacity - used, "%s{\"id\":\"%s\",\"protocol\":\"%s\",\"address\":\"%s\",\"port\":%u}",
            count++ ? "," : "", listener->identity.id, listener->spec.protocol==STEER_PROTOTYPE_HYSTERIA2?"hysteria2":listener->identity.vless ? "vless" : "socks",
            listener->spec.address, listener->spec.port);
        if (n < 0 || (size_t)n >= capacity - used) return 0;
        used += (size_t)n;
    }
    const char *hy2="false",*hy2_udp="false",*provider="",*wg_cap="";
    char inbound_cap[256]="";
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->linked_wg)wg_cap="\"spec_v3_wireguard_stream_outbound_netns\":true,";
    if(h->socks_vpn.wg_inbound_validate){
        int active=h->current&&h->current->config&&h->current->config->wg_inbound_validate!=NULL;
        int available=h->inbound_runtime&&!h->split_fenced&&!h->durability_uncertain&&!h->stopping&&
            !h->store_busy&&h->inbound.recovered&&!h->inbound.fenced&&!h->inbound.staged&&ready&&h->current&&h->current->config&&
            h->current->config->format==STEER_STORE_FORMAT_SPEC_V3&&
            h->current->config->listener_count==1&&h->current->config->listeners[0].enabled&&
            h->current->config->listeners[0].protocol==STEER_PROTOTYPE_SOCKS;
        snprintf(inbound_cap,sizeof inbound_cap,
            "\"spec_v3_wg_inbound_netns\":{\"mode\":\"%s\",\"add\":%s,\"remove\":%s,\"replace\":false},",
            h->inbound_runtime?"experimental":"validate-only",
            available&&!active&&!h->inbound_removed?"true":"false",available&&active?"true":"false");
    }
#endif
#ifdef STEER_PROTOTYPE_HY2
    hy2="true";hy2_udp=h->current&&h->current->datagrams?"true":"false";provider=",\"hysteria2\"";
#endif
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h->socks_vpn.named_vless_tls){
        n=snprintf(out+used,capacity-used,"],\"capabilities\":{\"spec_v3_profile\":\"named-vless-verified-tls-v1\","
            "\"spec_v3_vless_tcp_verified_tls_outbound\":true,\"providers\":[\"socks\",\"vless\"]},\"drainingListeners\":[]}");
        return n<0||(size_t)n>=capacity-used?0:used+(size_t)n;
    }
#endif
    if(h->experimental_durable_split){
        n=snprintf(out+used,capacity-used,"],\"selectedRevision\":%s",revision);
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
        n=snprintf(out+used,capacity-used,",\"runtimeGeneration\":%llu,\"splitFenced\":%s",
            (unsigned long long)h->current->number,h->split_fenced?"true":"false");
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
#ifdef STEER_PROTOTYPE_WG_NETNS
        if(h->inbound_runtime){
            const char *barrier=h->inbound.barrier_state==STEER_INBOUND_BARRIER_CLOSED?"closed":
                h->inbound.barrier_state==STEER_INBOUND_BARRIER_OPEN?"open":
                h->inbound.barrier_state==STEER_INBOUND_BARRIER_ABSENT?"absent":"unknown";
            n=snprintf(out+used,capacity-used,",\"inboundBarrier\":\"%s\"",barrier);
            if(n<0||(size_t)n>=capacity-used)return 0;
            used+=(size_t)n;
        }
#endif
    }else{
        if(used+1>=capacity)return 0;
        out[used++]=']';
    }
#ifdef STEER_PROTOTYPE_HY2
    if(h->client_limit==CLIENTS) {
        n=snprintf(out+used,capacity-used,",\"hy2TcpFlowsPerOutbound\":%u",h->hy2_tcp_limit);
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
    }
#endif
#ifdef FULL_TCP_BUDGETS
    if(h->socks_hy2_rx.slots){
        n=snprintf(out+used,capacity-used,",\"socksHy2UdpReceiveSlots\":%u,\"maxSocksHy2UdpReceiveSlots\":%u,\"namedHy2UdpConnections\":%u",
            h->socks_hy2_rx.used,h->socks_hy2_rx.slots,h->named_hy2_udp.live);
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
    }
    if (h->client_limit == CLIENTS || expanded_vless(h)) {
        n=snprintf(out+used,capacity-used,",\"vlessTcpStreamsPerOutbound\":%u",h->client_limit);
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
    }
#endif
    n=snprintf(out+used,capacity-used,",\"capabilities\":{\"spec_v3_profile\":\"linked-socks-v1\",\"spec_v3_vless_tcp\":true,"
#ifdef STEER_MANAGEMENT
        "\"management_observe\":true,\"management_jobs\":true,\"management_explain\":true,"
#endif
        "%s%s\"spec_v3_socks_tcp_userpass\":true,\"spec_v3_socks_vpn_bind\":{\"auth\":\"userpass\",\"addresses\":[",wg_cap,inbound_cap);
    if(n<0||(size_t)n>=capacity-used)return 0;
    used+=(size_t)n;
    for(i=0;i<h->socks_vpn.count;i++){
        n=snprintf(out+used,capacity-used,"%s\"%s\"",i?",":"",h->socks_vpn.entries[i].address);
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
    }
    if (expanded_vless(h))
        n=snprintf(out+used,capacity-used,"]},\"spec_v3_vless_tcp_outbound\":true,\"providers\":[\"socks\",\"vless\"]},\"drainingListeners\":[");
    else if (h->client_limit > CLIENTS)
        n=snprintf(out+used,capacity-used,"]},\"providers\":[\"socks\",\"vless\"]},\"drainingListeners\":[");
    else n=snprintf(out+used,capacity-used,"]},"
#ifdef STEER_PROTOTYPE_SOCKS_UDP
        "\"spec_v3_socks_udp_associate_loopback_ipv4\":true,"
        "\"spec_v3_socks_udp_outbound_loopback_ipv4\":true,"
#endif
#ifdef STEER_PROTOTYPE_VLESS_OUTBOUND
        "\"spec_v3_vless_tcp_outbound\":true,"
#endif
#ifdef STEER_PROTOTYPE_SOCKS_OUTBOUND
        "\"spec_v3_socks_tcp_outbound\":true,"
#endif
#ifdef STEER_PROTOTYPE_HY2
        "\"spec_v3_hysteria2_stream_only_inbound\":true,"
        "\"spec_v3_hysteria2_tcp_outbound\":true,"
        "\"spec_v3_hysteria2_numeric_udp_1000_outbound\":true,"
#endif
        "\"spec_v3_hysteria2\":%s,\"providers\":[\"socks\",\"vless\"%s],\"inbound\":{\"hysteria2\":{\"tcp\":%s,\"udp\":%s,\"tls\":%s}}},\"drainingListeners\":[",hy2_udp,provider,hy2,hy2_udp,hy2);
    if(n<0||(size_t)n>=capacity-used)return 0;
    used+=(size_t)n;count=0;
#ifdef STEER_PROTOTYPE_HY2
    for(i=0;i<LISTENERS;i++)if(h->listeners[i].hy2&&h->listeners[i].retiring) {
        const struct listener *listener=&h->listeners[i];uint64_t now=(uint64_t)loop_now_ms();
        n=snprintf(out+used,capacity-used,"%s{\"id\":\"%s\",\"protocol\":\"hysteria2\",\"port\":%u,\"drainRemainingMs\":%llu}",
            count++?",":"",listener->spec.id,listener->spec.port,(unsigned long long)(listener->drain_deadline>now?listener->drain_deadline-now:0));
        if(n<0||(size_t)n>=capacity-used)return 0;
        used+=(size_t)n;
    }
#endif
#ifdef STEER_PROTOTYPE_HY2
    n=snprintf(out+used,capacity-used,"],\"udpBudget\":{\"receiveSlots\":%u,\"maxReceiveSlots\":%u,\"uploadBytes\":%llu,\"maxUploadBytes\":%llu,\"packets\":%u,\"maxPackets\":%u}}",
        h->datagram_budget.receives,h->datagram_budget.max_receives,(unsigned long long)h->datagram_budget.upload_bytes,
        (unsigned long long)h->datagram_budget.max_upload_bytes,h->datagram_budget.packets,h->datagram_budget.max_packets);
    if(n<0||(size_t)n>=capacity-used)return 0;
    return used+(size_t)n;
#else
    if (capacity - used < 3) return 0;
    memcpy(out + used, "]}", 3);
    return used + 2;
#endif
}
static void close_control(struct control *c)
{
    if (c->fd < 0) return;
    if(c->waiting_prepare&&c->host->preparer)steer_prototype_prepare_cancel(c->host->preparer,(unsigned)(c-c->host->controls),c->serial);
    c->waiting_prepare=0;
    loop_fd_del(c->host->loop, c->fd); close(c->fd); c->fd = -1;
    loop_timer_free(c->deadline); c->deadline = NULL;
}
static void control_timeout(struct loop *l, struct loop_timer *t, void *arg)
{
    (void)l; (void)t; close_control(arg);
}
static void control_response(struct control *c, int code, const char *body, size_t length)
{
    int n;
    if (code == 200) n = snprintf(c->output, sizeof(c->output), "OK %zu\n", length);
    else n = snprintf(c->output, sizeof(c->output), "ERR %d %zu\n", code, length);
    if (n < 0 || length > sizeof(c->output) - (size_t)n) { close_control(c); return; }
    memcpy(c->output + n, body, length); c->output_length = (size_t)n + length;
    c->writing = 1;
    if (loop_fd_mod(c->host->loop, c->fd, EPOLLOUT)) close_control(c);
}
static void control_error(struct control *c, int code)
{
    char body[160];
    int n = snprintf(body, sizeof(body), "{\"error\":\"request rejected\",\"persistence\":%s,\"durability_uncertain\":%s}",
        c->host->store ? "true" : "false", c->host->durability_uncertain ? "true" : "false");
    control_response(c, code, body, (size_t)n);
}
static void applied_response(struct control *c, int code)
{
    struct host *h = c->host;
    char body[320];
    int n = snprintf(body, sizeof(body), "{\"applied\":true,\"revision\":%llu,\"generation\":%llu,\"persistence\":%s,\"durability_uncertain\":%s%s}",
        (unsigned long long)h->current->number, (unsigned long long)h->current->number,
        h->store ? "true" : "false", h->durability_uncertain ? "true" : "false",
        code == 200 ? "" : ",\"error\":\"durability_uncertain\"");
    control_response(c, code, body, (size_t)n);
}
static void *store_worker(void *arg)
{
    struct store_writer *writer = arg;
    for (;;) {
        struct steer_prototype_store_transaction *transaction = NULL;
        struct steer_prototype_store_result result = {{STEER_PV1_OK, 0}, 0};
        struct prepared *prepared;
        uint64_t wake = 1;
        pthread_mutex_lock(&writer->lock);
        while (!writer->queued && !writer->stopping) pthread_cond_wait(&writer->changed, &writer->lock);
        if (writer->stopping) { pthread_mutex_unlock(&writer->lock); break; }
        prepared = writer->prepared; writer->queued = 0;
        pthread_mutex_unlock(&writer->lock);
        result.error = steer_prototype_store_prepare(writer->host->store, prepared->generation->config, &transaction);
        if (!result.error.code) {
            result = steer_prototype_store_commit(transaction);
            (void)steer_prototype_store_abort(transaction);
        }
        pthread_mutex_lock(&writer->lock);
        writer->result = result; writer->done = 1;
        pthread_mutex_unlock(&writer->lock);
        while (write(writer->wake, &wake, sizeof(wake)) < 0 && errno == EINTR) {}
    }
    return NULL;
}
static void writer_ready(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct host *h = arg;
    struct store_writer *writer = &h->writer;
    struct steer_prototype_store_result result;
    struct prepared *prepared;
    struct control *control;
    uint64_t wake, serial;
    (void)l; (void)events;
    while (read(fd, &wake, sizeof(wake)) < 0 && errno == EINTR) {}
    pthread_mutex_lock(&writer->lock);
    if (!writer->done) { pthread_mutex_unlock(&writer->lock); return; }
    prepared = writer->prepared; result = writer->result;
    writer->prepared = NULL; writer->done = 0;
    pthread_mutex_unlock(&writer->lock);
    control = prepared->control; serial = prepared->control_serial;
    int published=result.phase>=STEER_PROTOTYPE_STORE_RENAMED;
    if(h->experimental_durable_split&&published&&
       (result.phase!=STEER_PROTOTYPE_STORE_SYNCED||result.error.code)){
        h->durability_uncertain=1;
        h->split_fenced=1;
        published=0;
    }
    int publication_failed=0;
#ifdef STEER_PROTOTYPE_SPLIT_FAULT
    publication_failed=h->test_fail_after_sync;
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(prepared->inbound_slot){
        int removal=prepared->inbound_slot==2;
        int rc=inbound_finish_slot(h,prepared,result);
        if(h->stopping&&((result.phase==STEER_PROTOTYPE_STORE_SYNCED&&
                         (rc!=ECANCELED||(removal&&h->inbound.barrier_state!=STEER_INBOUND_BARRIER_ABSENT)))||
                         h->inbound.durable_unknown))h->inbound_shutdown_error=1;
        if(rc){
            published=0;
            if(h->inbound.fenced)h->split_fenced=1;
            if(h->inbound.durable_unknown)h->durability_uncertain=1;
            if(result.phase==STEER_PROTOTYPE_STORE_SYNCED&&!result.error.code&&
               !h->inbound.durable_unknown)publication_failed=1;
        }
    }
#endif
    if(h->experimental_durable_split&&publication_failed&&
       result.phase==STEER_PROTOTYPE_STORE_SYNCED&&!result.error.code){
        struct generation *candidate=prepared->generation;
        free(h->selected_document);
        h->selected_document=candidate->document;
        h->selected_length=candidate->document_length;
        h->selected_revision=candidate->number;
        candidate->document=NULL;candidate->document_length=0;
        h->split_fenced=1;h->durability_uncertain=0;
        published=0;
    }
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->linked_wg&&published&&result.phase!=STEER_PROTOTYPE_STORE_SYNCED){
        h->durability_uncertain=1;
        h->wg_fenced=1; /* leave both journal generations for restart */
        published=0;
    }
    if(h->linked_wg&&published)steer_linked_wg_commit(h->linked_wg,prepared->generation->config,
        prepared->generation->wg_stream);
#endif
    if (published) {
        h->durability_uncertain = result.phase != STEER_PROTOTYPE_STORE_SYNCED;
        publish_prepared(h, prepared);
    } else discard_prepared(h, prepared);
    h->store_busy = 0; free(prepared);
    if (control && control->fd >= 0 && control->serial == serial && control->waiting_store) {
        control->waiting_store = 0;
        if (published) applied_response(control, result.error.code ? 503 : 200);
        else control_error(control, 503);
    }
    loop_timer_set(h->work, 0);
}
static int start_writer(struct host *h)
{
    struct store_writer *writer = &h->writer;
    writer->host = h;
    if (pthread_mutex_init(&writer->lock, NULL)) return 0;
    if (pthread_cond_init(&writer->changed, NULL)) { pthread_mutex_destroy(&writer->lock); return 0; }
    writer->initialized = 1;
    writer->wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (writer->wake < 0 || loop_fd_add(h->loop, writer->wake, EPOLLIN, writer_ready, h)) return 0;
    if (pthread_create(&writer->thread, NULL, store_worker, writer)) return 0;
    writer->started = 1; return 1;
}
static void stop_writer(struct host *h)
{
    struct store_writer *writer = &h->writer;
    if (writer->started) {
        pthread_mutex_lock(&writer->lock); writer->stopping = 1;
        pthread_cond_signal(&writer->changed); pthread_mutex_unlock(&writer->lock);
        pthread_join(writer->thread, NULL);
    }
    if (writer->wake >= 0) { loop_fd_del(h->loop, writer->wake); close(writer->wake); }
    if (writer->initialized) { pthread_cond_destroy(&writer->changed); pthread_mutex_destroy(&writer->lock); }
}
static int queue_durable(struct control *c,struct prepared *prepared)
{
    struct host *h = c->host;
    if (h->store_busy) return 503;
    prepared->control = c; prepared->control_serial = c->serial;
    if (loop_fd_mod(h->loop, c->fd, 0))return 503;
    c->waiting_store = 1; h->store_busy = 1;
    pthread_mutex_lock(&h->writer.lock);
    h->writer.prepared = prepared; h->writer.queued = 1;
    pthread_cond_signal(&h->writer.changed); pthread_mutex_unlock(&h->writer.lock);
    return 0; /* response deferred until the writer's eventfd completion */
}
#ifdef STEER_MANAGEMENT
/* The worker never sees live relay slots. Keep only the result metadata
 * of completed diagnostic lookups, with no names, credentials or addresses. */
static int management_snapshot(struct host *h,struct steer_prototype_prepared_input *input)
{
    const struct steer_job_route *q=&input->route;
    if(q->port)return steer_management_explain(h->current->config,h->current->policy,
            q,input->expected,input->report,sizeof input->report);
    if(q->operation==JOB_DNS_RESULT){
        unsigned i=h->dns_next;
        h->dns_history[i].ttl=q->ttl;
        h->dns_history[i].rcode=q->rcode;
        h->dns_history[i].ipv6=q->ipv6;
        h->dns_history[i].revision=input->expected;
        h->dns_next=(i+1)%16;
        if(h->dns_count<16)h->dns_count++;
        return 0;
    }
    if(q->operation==JOB_READ)return 0;
    FILE *f=fmemopen(input->report,sizeof input->report,"w");
    if(!f)return 503;
    fprintf(f,"{\"revision\":\"%llu\",\"items\":[",(unsigned long long)input->expected);
    if(q->operation==JOB_CONNECTIONS){
        const char *const phases[]={"handshake","reply","dialing","relay","closing","udp","packets","mux"};
        unsigned count=0;
        for(unsigned i=0;i<h->client_limit;i++){
            const struct client *c=&h->clients[i];
            if(!c->live)continue;
            fprintf(f,"%s{\"generation\":\"%llu\",\"state\":\"%s\",\"inbound\":",
                    count++?",":"",(unsigned long long)c->generation->number,phases[c->phase]);
            jsonw_str(f,c->socks?c->socks->inbound:c->identity.id);
            fputc('}',f);
        }
    }else{
        for(unsigned n=0;n<h->dns_count;n++){
            unsigned i=(h->dns_next+15-n)%16;
            fprintf(f,"%s{\"generation\":\"%llu\",\"type\":\"%s\",\"rcode\":%u,\"ttl\":%u}",
                    n?",":"",(unsigned long long)h->dns_history[i].revision,
                    h->dns_history[i].ipv6?"AAAA":"A",h->dns_history[i].rcode,h->dns_history[i].ttl);
        }
    }
    fputs("]}",f);
    int ok=!fflush(f)&&!ferror(f)&&ftell(f)>0&&(size_t)ftell(f)<sizeof input->report;
    fclose(f);
    return ok?0:503;
}
#endif
static void prepared_ready(void *user,struct steer_prototype_prepared_input *input) {
    struct host *h=user;struct control *c;struct prepared *prepared;int code,n;char body[128];
    loop_timer_set(h->work,0);
    if(h->stopping||input->control_index>=CONTROLS)return;
    c=&h->controls[input->control_index];
    if(c->fd<0||c->serial!=input->serial||!c->waiting_prepare)return;
    c->waiting_prepare=0;
    if(input->error||(uint64_t)loop_now_ms()>=input->deadline_ms) {
        control_error(c,input->error&&input->error!=499?input->error:408);return;
    }
#ifdef STEER_MANAGEMENT
    if(input->validate==STEER_JOB_REPORT){
        if(h->split_fenced||h->durability_uncertain)control_error(c,503);
        else if(input->expected!=h->current->number)control_error(c,409);
        else {
            int rc=management_snapshot(h,input);
            if(rc)control_error(c,rc);
            else control_response(c,200,input->report,strlen(input->report));
        }
        return;
    }
#endif
    /* CAS is rechecked after worker result, before any bind/route preparation. */
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->inbound_runtime&&h->split_fenced) { control_error(c,503);return; }
#endif
    if(!input->validate&&h->split_fenced) { control_error(c,503);return; }
    if(!input->validate&&input->expected!=h->current->number) { control_error(c,409);return; }
    prepared=calloc(1,sizeof *prepared);if(!prepared) { control_error(c,503);return; }
    code=prepare_configuration(h,NULL,0,input->expected,input->validate,0,0,prepared,input);
    if(code!=200) { free(prepared);control_error(c,code);return; }
    if((uint64_t)loop_now_ms()>=input->deadline_ms) {
        if(prepared->generation)discard_prepared(h,prepared);
        free(prepared);control_error(c,408);return;
    }
    if(input->validate) {
        int validation_only=prepared->validation_only;
        free(prepared);n=snprintf(body,sizeof body,"{\"valid\":true,\"persistence\":%s%s}",h->store?"true":"false",
            validation_only?",\"validationOnly\":true,\"candidateRuntimeReady\":false":"");
        control_response(c,200,body,(size_t)n);return;
    }
    if(h->store) {
        code=queue_durable(c,prepared);
        if(code) { discard_prepared(h,prepared);free(prepared);control_error(c,code); }
    } else { publish_prepared(h,prepared);free(prepared);applied_response(c,200); }
}
static int decimal(const char **cursor, uint64_t *value)
{
    const char *p = *cursor;
    *value = 0;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') {
        unsigned digit = (unsigned)(*p++ - '0');
        if (*value > (UINT64_MAX - digit) / 10) return 0;
        *value = *value * 10 + digit;
    }
    *cursor = p;
    return 1;
}
static int control_header(struct control *c)
{
    char header[128], *newline = memchr(c->input, '\n', c->used);
    const char *p;
    uint64_t length = 0;
    if (!newline) return c->used < sizeof(header) ? 0 : -1;
    c->header_length = (size_t)(newline - c->input) + 1;
    if (c->header_length >= sizeof(header)) return -1;
    if (memchr(c->input, 0, c->header_length)) return -1;
    memcpy(header, c->input, c->header_length - 1); header[c->header_length - 1] = 0;
    if (!strcmp(header, "STATUS")) c->operation = 1;
    else if (!strcmp(header, "GET")) c->operation = 2;
    else if (!strncmp(header, "VALIDATE ", 9)) {
        p = header + 9; c->operation = 3;
        if (!decimal(&p, &length) || *p) return -1;
#ifdef STEER_MANAGEMENT
    } else if (!strncmp(header,"JOB ",4)) {
        p=header+4;c->operation=5;
        if(!decimal(&p,&c->expected)||*p++!=' '||!decimal(&p,&length)||*p)return -1;
#endif
    } else if (!strncmp(header, "APPLY ", 6)) {
        p = header + 6; c->operation = 4;
        if (!decimal(&p, &c->expected) || *p++ != ' ' || !decimal(&p, &length) || *p) return -1;
    } else return -1;
    if (length > STEER_PROTOTYPE_CONFIG_MAX_BYTES || (c->operation >= 3 && !length)) return -1;
    c->body_length = (size_t)length; c->parsed = 1;
    return 1;
}
static void control_execute(struct control *c)
{
    struct host *h = c->host;
    char status[8192];
    size_t length;
    int code;
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h->wg){
        code=steer_prototype_wg_request(h->wg,c->operation,c->expected,c->input+c->header_length,
            c->body_length,c->input,sizeof(c->input),&length);
        control_response(c,code,c->input,length);
        return;
    }
#endif
    if (c->operation == 1) {
        length = status_json(h, status, sizeof(status));
        control_response(c, 200, status, length);
    } else if (c->operation == 2) {
        struct generation *g = h->current;
        if(h->experimental_durable_split&&h->durability_uncertain){control_error(c,503);return;}
        const char *document=h->selected_document?h->selected_document:g->document;
        size_t document_length=h->selected_document?h->selected_length:g->document_length;
        uint64_t revision=h->selected_document?h->selected_revision:g->number;
        if(!steer_control_get_frame(c->output,sizeof c->output,&c->output_length,document,document_length,
            revision,g->number,h->experimental_durable_split,h->split_fenced,h->store!=NULL,h->durability_uncertain)){
            control_error(c,500);return;
        }
        c->writing=1;
        if(loop_fd_mod(c->host->loop,c->fd,EPOLLOUT))close_control(c);
    } else {
        uint64_t generation=h->current->number+1;
        if(c->operation==4&&h->split_fenced){control_error(c,503);return;}
#ifdef STEER_PROTOTYPE_WG_NETNS
        if(h->linked_wg){
            if(h->wg_fenced||(c->operation==4&&h->wg_retire_error)){control_error(c,503);return;}
            generation=h->wg_next;
        }
#endif
        if(c->operation>=4&&c->expected!=h->current->number) { control_error(c,409);return; }
        if(!h->preparer||h->store_busy||steer_prototype_prepare_busy(h->preparer)) { control_error(c,503);return; }
        int validate=c->operation==3;
#ifdef STEER_MANAGEMENT
        if(c->operation==5)validate=STEER_JOB_REPORT;
#endif
        code=steer_prototype_prepare_submit(h->preparer,c->input+c->header_length,c->body_length,generation,
            c->expected,(unsigned)(c-h->controls),c->serial,validate,c->deadline_ms);
        if(code) { control_error(c,code);return; }
        c->waiting_prepare=1;
        /* The full request is already buffered. A peer may close only its
         * write half and still expect the reply. HUP/ERR are always reported. */
        if(loop_fd_mod(h->loop,c->fd,0)) {
            steer_prototype_prepare_cancel(h->preparer,(unsigned)(c-h->controls),c->serial);c->waiting_prepare=0;control_error(c,503);
        }
    }
}
static void control_ready(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct control *c = arg;
    ssize_t n;
    (void)l;
    if (c->waiting_store||c->waiting_prepare) {
        if (events & (EPOLLHUP | EPOLLERR)) close_control(c);
        return;
    }
    if (c->writing) {
        do { n = send(fd, c->output + c->sent, c->output_length - c->sent, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n <= 0) { close_control(c); return; }
        c->sent += (size_t)n;
        if (c->sent == c->output_length) close_control(c);
        return;
    }
    do { n = recv(fd, c->input + c->used, sizeof(c->input) - c->used, 0); } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (n <= 0) { close_control(c); return; }
    c->used += (size_t)n;
    if (!c->parsed && control_header(c) < 0) { control_error(c, 400); return; }
    if (!c->parsed) return;
    if (c->used > c->header_length + c->body_length) { control_error(c, 400); return; }
    if (c->used == c->header_length + c->body_length) control_execute(c);
}
static void accept_controls(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct host *h = arg;
    unsigned attempt, i;
    (void)events;
    for (attempt = 0; attempt < CONTROLS; ++attempt) {
        struct control *c;
        struct ucred peer; socklen_t peer_length = sizeof(peer);
        int accepted = accept4(fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (accepted < 0) return;
        if (getsockopt(accepted, SOL_SOCKET, SO_PEERCRED, &peer, &peer_length) || peer.uid != geteuid()) {
            close(accepted); continue;
        }
        for (i = 0; i < CONTROLS && h->controls[i].fd >= 0; ++i) {}
        if (i == CONTROLS) { close(accepted); continue; }
        c = &h->controls[i];
        { uint64_t serial = c->serial + 1; memset(c, 0, sizeof(*c)); c->serial = serial; }
        c->host = h; c->fd = accepted;
        c->deadline_ms=(uint64_t)loop_now_ms()+5000;
        c->deadline = loop_timer_new(l, control_timeout, c);
        if (!c->deadline || loop_fd_add(l, accepted, EPOLLIN | EPOLLRDHUP, control_ready, c)) {
            close_control(c); continue;
        }
        loop_timer_set(c->deadline, 5000);
    }
}
static int bind_control(struct host *h, const char *path)
{
    struct sockaddr_un address = {0};
    struct stat directory;
    char parent[sizeof(address.sun_path)], *slash;
    mode_t previous;
    unsigned i;
    if (*path != '/' || strlen(path) >= sizeof(address.sun_path)) return 0;
    strcpy(parent, path); slash = strrchr(parent, '/');
    if (!slash || slash == parent) return 0;
    *slash = 0;
    if (stat(parent, &directory) || !S_ISDIR(directory.st_mode) ||
        directory.st_uid != geteuid() || (directory.st_mode & 0077)) return 0;
    h->controls = calloc(CONTROLS, sizeof(*h->controls));
    if (!h->controls) return 0;
    for (i = 0; i < CONTROLS; ++i) h->controls[i].fd = -1;
    address.sun_family = AF_UNIX; strcpy(address.sun_path, path);
    h->control_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (h->control_fd < 0) return 0;
    previous = umask(0077);
    i = (unsigned)bind(h->control_fd, (struct sockaddr *)&address, sizeof(address));
    umask(previous);
    if (i != 0) return 0; /* Never unlink an existing path. */
    strcpy(h->control_path, path);
    if (chmod(path, 0600)) return 0;
    if (listen(h->control_fd, CONTROLS) || loop_fd_add(h->loop, h->control_fd, EPOLLIN, accept_controls, h)) return 0;
    return 1;
}
int steer_prototype_main(int argc, char **argv)
{
    struct host h = {0}; struct client clients[CLIENTS] = {{0}};
    char *document = NULL, status[8192];
    const char *state_dir = NULL;
    struct steer_store_document *snapshot = NULL;
    struct steer_pv1_error error;
    FILE *file;
    size_t length = 0;
    int result = 1, seed = 0, linked_wg=0, inbound_validate=0, inbound_runtime=0;
#ifdef STEER_PROTOTYPE_WG_NETNS
    /* One exclusive opt-in profile, kernel dataplane, serialized control.
     * fd 3 must pin the original netns from before entry into the fixture. */
    int restore=argc==7&&!strcmp(argv[6],"--restore-on-boot");
    if((argc==6||restore||argc==8||argc==9)&&!strcmp(argv[1],"--wg-netns-profile")&&!strcmp(argv[2],"--control")&&
       !strcmp(argv[4],"--state-dir")){
        uint64_t socks=0;
        if(argc>=8){
            const char *p=argv[7];
            if(strcmp(argv[6],"--socks-port")||!decimal(&p,&socks)||*p||!socks||socks>UINT16_MAX)return 2;
        }
        if(argc==9&&strcmp(argv[8],"--scoped-route"))return 2;
        if(!initialize_cli(&h,clients))goto cleanup;
        if(steer_prototype_wg_open(argv[5],3,(uint16_t)socks,argc==9,restore,&h.wg))goto cleanup;
        if(socks){
            /* Frontend lifetime is independent of WG revisions; each accepted
             * SOCKS request still pins the published WG revision. */
            struct generation *g=&h.generations[0];
            struct listener *l=&h.listeners[0];
            g->number=1;
            if(!prepare_stream_routes(&h,g,NULL))goto cleanup;
            strcpy(l->identity.id,"socks-entry");
            strcpy(l->spec.id,"socks-entry");
            strcpy(l->spec.address,"127.0.0.1");
            l->spec.protocol=STEER_PROTOTYPE_SOCKS;
            l->spec.port=(uint16_t)socks;
            prepare_socks(g,0,l);
            if(!bind_listener(&h,l,NULL))goto cleanup;
            h.current=g;l->active=1;
            set_socks_admission(g,1);
        }
        if(!bind_control(&h,argv[3]))goto cleanup;
        size_t ready;
        (void)steer_prototype_wg_request(h.wg,1,0,NULL,0,status,sizeof(status),&ready);
        printf("READY %.*s\n",(int)ready,status);fflush(stdout);
        result=loop_run(h.loop);
        goto cleanup;
    }
#endif
    if(argc<5||strcmp(argv[1],"--config")||strcmp(argv[3],"--control"))return 2;
    for(int i=5;i<argc;){
        if(!strcmp(argv[i],"--state-dir")&&i+1<argc&&!state_dir){
            state_dir=argv[i+1];i+=2;
        }else if(!strcmp(argv[i],"--allow-socks-vpn-bind")&&i+3<argc){
            if(!steer_prototype_socks_vpn_allow(&h.socks_vpn,argv[i+1],argv[i+2],argv[i+3])){
                fputs("invalid or duplicate SOCKS VPN startup allowlist entry\n",stderr);
                return 2;
            }
            i+=4;
        }
        else if(!strcmp(argv[i],"--experimental-durable-split")&&!h.experimental_durable_split){
            h.experimental_durable_split=1;i++;
        }
#ifdef STEER_PROTOTYPE_SPLIT_FAULT
        else if(!strcmp(argv[i],"--test-fail-after-sync")&&!h.test_fail_after_sync){
            h.test_fail_after_sync=1;i++;
        }
#endif
#ifdef FULL_TCP_BUDGETS
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
        else if(!strcmp(argv[i],"--named-vless-verified-tls")&&!h.socks_vpn.named_vless_tls){
            h.socks_vpn.named_vless_tls=1;i++;
        }
#endif
        else if(!strcmp(argv[i],"--hy2-outbound-udp-flows") && i+1<argc && !h.socks_hy2_rx.slots){
            if(strcmp(argv[i+1],"24"))return 2;
            h.socks_hy2_rx.slots=STEER_HY2_OPT_UDP_FLOWS;
            h.socks_hy2_rx.capacity=STEER_HY2_UDP_PAYLOAD_MAX;
            i+=2;
        }
        else if(!strcmp(argv[i],"--hy2-outbound-tcp-flows") && i+1<argc && !h.hy2_tcp_limit){
            if(!strcmp(argv[i+1],"16"))h.hy2_tcp_limit=STEER_HY2_DEFAULT_FLOWS;
            else if(!strcmp(argv[i+1],"24"))h.hy2_tcp_limit=STEER_HY2_EXPANDED_TCP_FLOWS;
            else if(!strcmp(argv[i+1],"32"))h.hy2_tcp_limit=STEER_HY2_MAX_TCP_FLOWS;
            else return 2;
            i+=2;
        }
        else if(!strcmp(argv[i],"--vless-outbound-tcp-flows") && i+1<argc && !h.client_limit){
            if(!strcmp(argv[i+1],"48"))h.client_limit=48;
            else if(!strcmp(argv[i+1],"96"))h.client_limit=VLESS_LARGE_CLIENTS;
            else return 2;
            h.vless_only=1;
            i+=2;
        }
        else if(!strcmp(argv[i],"--direct-tcp-clients") && i+1<argc && !h.client_limit){
            if(!strcmp(argv[i+1],"100"))h.client_limit=100;
            else if(!strcmp(argv[i+1],"1000"))h.client_limit=1000;
            else return 2;
            i+=2;
        }
        else if(!strcmp(argv[i],"--allow-wg-stream-netns")&&!linked_wg){linked_wg=1;i++;}
        else if(!strcmp(argv[i],"--validate-wg-inbound-netns")&&!inbound_validate){inbound_validate=1;i++;}
#endif
#ifdef STEER_PROTOTYPE_WG_NETNS
        else if(!strcmp(argv[i],"--experimental-wg-inbound-netns")&&!inbound_runtime){inbound_runtime=1;i++;}
#endif
        else return 2;
    }
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    if(h.socks_vpn.named_vless_tls){
        struct rlimit lim;
#ifdef FULL_TCP_BUDGETS
        if(h.socks_hy2_rx.slots)return 2; /* exclusive startup profiles, in either CLI order */
#endif
        /* The parsed TLS flag and (optionally) the state-dir pair must be the
         * entire option list. Use the existing refs-only store and writer. */
        if(argc!=(state_dir?8:6) || getrlimit(RLIMIT_NOFILE,&lim) || lim.rlim_cur<TCP_FD_RESERVE)return 2;
    }
#endif
    if(h.experimental_durable_split&&!state_dir)return 2;
#ifdef STEER_PROTOTYPE_HY2
    if(h.hy2_tcp_limit&&(h.client_limit||linked_wg||inbound_validate||inbound_runtime))return 2;
    if(!h.hy2_tcp_limit)h.hy2_tcp_limit=STEER_HY2_DEFAULT_FLOWS;
#endif
    if(h.client_limit&&(linked_wg||inbound_validate||inbound_runtime))return 2;
#ifdef FULL_TCP_BUDGETS
    if(h.socks_hy2_rx.slots && (h.client_limit||linked_wg||inbound_validate||inbound_runtime))return 2;
    if(h.client_limit || h.hy2_tcp_limit==STEER_HY2_MAX_TCP_FLOWS || h.socks_hy2_rx.slots){
        struct rlimit lim;
        unsigned need=2*(h.client_limit ? h.client_limit : CLIENTS) + TCP_FD_RESERVE;
        /* Allow the 32 controls + relays, plus one backend FD per RX slot. */
        if(h.socks_hy2_rx.slots)need+=h.socks_hy2_rx.slots+STEER_DRAFT_HY2_UDP_RECEIVES;
        /* Each VLESS binding has a backend eventfd and a lease eventfd.
         * Old generations can retain all bindings, not only the selected one. */
        if(h.vless_only && h.client_limit==VLESS_LARGE_CLIENTS)
            need+=2*GENERATIONS*STEER_POLICY_STREAM_BINDINGS_MAX;
        if(getrlimit(RLIMIT_NOFILE,&lim) || lim.rlim_cur<need){
            fprintf(stderr,"%s requires soft NOFILE >= %u\n",
                h.socks_hy2_rx.slots ? "--hy2-outbound-udp-flows" :
                !h.client_limit ? "--hy2-outbound-tcp-flows" :
                h.vless_only ? "--vless-outbound-tcp-flows" : "--direct-tcp-clients",need);
            return 2;
        }
    }
#endif
    if(h.experimental_durable_split&&(linked_wg||inbound_validate))return 2;
    if(inbound_runtime&&(linked_wg||inbound_validate||!state_dir))return 2;
#ifdef STEER_PROTOTYPE_SPLIT_FAULT
    if(h.test_fail_after_sync&&(!h.experimental_durable_split||inbound_runtime))return 2;
#endif
    if(inbound_validate||inbound_runtime){
#ifdef STEER_PROTOTYPE_WG_NETNS
        struct steer_draft_wg_linux_link *gate=NULL;
        if(linked_wg||!state_dir||steer_prototype_wg_gate(3,0,&gate))return 2;
        if(inbound_runtime){h.inbound_runtime=1;h.inbound_guard.link=gate;h.experimental_durable_split=1;}
        else steer_draft_wg_linux_link_close(gate);
        h.socks_vpn.wg_inbound_validate=1;
#else
        return 2;
#endif
    }
    if (!initialize_cli(&h, clients)) goto cleanup;
#ifdef STEER_PROTOTYPE_NAMED_VLESS_TLS
    /* VLESS carries the target address. Its own numeric peer needs no DNS. */
    if(!h.socks_vpn.named_vless_tls)
#endif
    if (!initialize_resolver(&h)) goto cleanup;
    if (state_dir) {
        if (steer_prototype_store_open(state_dir, &h.store).code) goto cleanup;
        if(!linked_wg){
            char path[PATH_MAX];struct stat st;
            int n=snprintf(path,sizeof(path),"%s/wg-linked-journal",state_dir);
            if(n<0||(size_t)n>=sizeof(path)||!lstat(path,&st)||errno!=ENOENT)goto cleanup;
        }
#ifdef STEER_PROTOTYPE_WG_NETNS
        if(linked_wg){
            if(steer_linked_wg_open(state_dir,3,&h.linked_wg))goto cleanup;
            h.socks_vpn.wg_stream=1;
        }
#endif
        error = steer_prototype_store_recover_document(h.store, &snapshot);
        if (error.code && error.code != STEER_PV1_UNSUPPORTED) goto cleanup;
        seed = error.code == STEER_PV1_UNSUPPORTED;
    }
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(linked_wg&&!h.linked_wg)goto cleanup;
#endif
    if (snapshot) {
        if(configure_initial(&h,snapshot->document,snapshot->length,snapshot->generation,snapshot->format)!=200)goto cleanup;
        steer_store_document_destroy(snapshot);snapshot=NULL;
    } else {
        document = malloc(STEER_PROTOTYPE_CONFIG_MAX_BYTES + 1);
        if (!document) goto cleanup;
        file = fopen(argv[2], "rb");
        if (!file) { result = 2; goto cleanup; }
        length = fread(document, 1, STEER_PROTOTYPE_CONFIG_MAX_BYTES + 1, file);
        if (ferror(file) || length > STEER_PROTOTYPE_CONFIG_MAX_BYTES) { fclose(file); result = 2; goto cleanup; }
        fclose(file);
        uint64_t initial=1;
#ifdef STEER_PROTOTYPE_WG_NETNS
        if(h.linked_wg){
            struct steer_draft_wg_stream *unused=NULL;
            if(steer_linked_wg_recover(h.linked_wg,NULL,NULL,&h.wg_next,&unused))goto cleanup;
            initial=h.wg_next;
        }
#endif
        if(configure_initial(&h,document,length,initial,0)!=200)goto cleanup;
    }
    if (!bind_control(&h, argv[4])) goto cleanup;
    if (h.store && !start_writer(&h)) goto cleanup;
    if(steer_prototype_prepare_create(h.loop,prepared_ready,&h,&h.socks_vpn,&h.preparer))goto cleanup;
    if (seed) {
        struct steer_prototype_store_transaction *transaction = NULL;
        struct steer_prototype_store_result committed;
        /* Startup has no dispatched packet IO. After this bootstrap, disk
         * operations are exclusively handed to the single writer worker. */
        if (steer_prototype_store_prepare(h.store, h.current->config, &transaction).code) goto cleanup;
        committed = steer_prototype_store_commit(transaction);
        (void)steer_prototype_store_abort(transaction);
        if (committed.phase < STEER_PROTOTYPE_STORE_RENAMED) goto cleanup;
        h.durability_uncertain = committed.phase != STEER_PROTOTYPE_STORE_SYNCED;
        if(h.experimental_durable_split&&h.durability_uncertain)goto cleanup;
#ifdef STEER_PROTOTYPE_WG_NETNS
        if(h.linked_wg){
            if(h.durability_uncertain){h.wg_fenced=1;goto cleanup;}
            steer_linked_wg_commit(h.linked_wg,h.current->config,h.current->wg_stream);
        }
#endif
    }
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h.inbound_runtime){
        char path[PATH_MAX];
        int n=snprintf(path,sizeof path,"%s/wg-inbound-journal",state_dir);
        if(n<0||(size_t)n>=sizeof path)goto cleanup;
        if(mkdir(path,0700)&&errno!=EEXIST)goto cleanup;
        int fd=open(state_dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if(fd<0)goto cleanup;
        int sync_error=fsync(fd);close(fd);
        if(sync_error)goto cleanup;
        if(steer_draft_wg_selection_open_inbound(path,64,&h.inbound.journal))goto cleanup;
        h.inbound.backend=&steer_draft_wg_linux_guard_backend;
#ifdef STEER_PROTOTYPE_INBOUND_FAULT
        h.inbound_fault_backend=steer_draft_wg_linux_guard_backend;
        h.inbound_fault_backend.guard=inbound_fault_guard;
        h.inbound.backend=&h.inbound_fault_backend;
#endif
        h.inbound.context=&h.inbound_guard;h.inbound.backend_guard=&h.inbound_guard.prepared;
        h.inbound.barrier_close=steer_draft_wg_linux_guard_barrier_close;
        h.inbound.barrier_open=steer_draft_wg_linux_guard_barrier_open;
#ifdef STEER_PROTOTYPE_INBOUND_PAUSE
        h.inbound.barrier_open=inbound_pause_open;
#endif
        struct steer_prototype_config *config=h.current->config;
        struct steer_draft_wg_revision revision=inbound_revision(config);
        uint64_t next;struct steer_draft_wg_guard_record record;
        if(!config->wg_inbound_validate){
            if(steer_linked_inbound_recover(&h.inbound,&revision,inbound_verify_none,inbound_deadline(),&next,&record))goto cleanup;
            if(steer_draft_wg_selection_inbound_had_published(h.inbound.journal,&revision,
                inbound_deadline(),&h.inbound_removed))goto cleanup;
        }else{
            struct awg_secrets keys={0};
            struct steer_draft_kernel_wg_guard_config guard=config->wg_inbound_validate->cfg.guard;
            guard.generation=config->generation;
            struct steer_linked_inbound_recovery recovery={.guard=h.inbound_guard,.revision=revision,
                .inbound=&guard,.policy=config->policy,.wireguard=&config->wg_inbound_validate->cfg.kernel,
                .keys=&keys,.require_down=1};
            h.inbound.context=&recovery;h.inbound.backend_guard=&recovery.guard.prepared;
            int rc=steer_linked_wg_keys(config->wg_inbound_validate,&keys)?EACCES:
                steer_linked_inbound_recover_down_checked(&h.inbound,&recovery,inbound_deadline(),&next,&record);
            if(!rc)rc=steer_linked_inbound_verify_down(&recovery,&record,inbound_deadline());
            h.inbound.context=&h.inbound_guard;h.inbound.backend_guard=&h.inbound_guard.prepared;
            awg_secrets_wipe(&keys);
            if(rc)goto cleanup;
            h.inbound.candidate.guard=record;
            h.inbound.barrier_state=STEER_INBOUND_BARRIER_UNKNOWN;
            rc=h.inbound.barrier_open(h.inbound.context,&record,inbound_deadline(),&h.inbound.barrier_state);
            if(rc||h.inbound.barrier_state!=STEER_INBOUND_BARRIER_OPEN)goto cleanup;
        }
    }
#endif
    length = status_json(&h, status, sizeof(status));
    printf("READY %.*s\n", (int)length, status); fflush(stdout);
    result = loop_run(h.loop);
#ifdef STEER_PROTOTYPE_WG_NETNS
    if(h.inbound_shutdown_error)result=1;
#endif
cleanup:
    cleanup_host(&h);
    loop_free(h.loop);
#ifdef STEER_PROTOTYPE_WG_NETNS
    steer_prototype_wg_close(h.wg);
    steer_linked_wg_close(h.linked_wg);
    steer_draft_wg_selection_close(h.inbound.journal);
    steer_draft_wg_linux_link_close(h.inbound_guard.link);
#endif
    free(document); steer_store_document_destroy(snapshot);
    return result;
}
