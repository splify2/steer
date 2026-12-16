/* SPDX-License-Identifier: GPL-3.0-only
 * Included only by the D1 loopback host. Socket ownership stays on the loop
 * shard. One pending frame per child, one shared downstream write. */
#define MUX_SESSIONS 8
struct mux_peer {
    struct client *client;
    struct vl_request target;
    uint16_t id;
    int fd, connecting, armed, ending;
    uint8_t bytes[VL_PACKET_LIMIT];
    size_t off, len;
};
struct lab_mux { struct mux_peer peers[MUX_SESSIONS]; };

static void mux_detach(struct mux_peer *s)
{
    if (s->armed) loop_fd_del(s->client->host->loop,s->fd);
    s->armed = 0;
}
static void mux_close(struct mux_peer *s)
{
    mux_detach(s);
    if (s->fd >= 0) close(s->fd);
    s->fd = -1;
}
static void mux_destroy(struct client *c)
{
    if (!c->mux) return;
    for (unsigned i = 0; i < MUX_SESSIONS; ++i) mux_close(c->mux->peers+i);
    free(c->mux); c->mux = NULL;
}
static int mux_connect(struct client *c, struct mux_peer *s, const struct vl_frame *f)
{
    if (c->generation != c->host->current) return 0;
    const struct vl_request *r = &f->target;
    struct steer_pv1_flow_metadata flow = client_flow(c);
    struct steer_pv1_endpoint dest = {.size = sizeof dest, .version = STEER_PV1_DRAFT_LAYOUT,
        .tag = r->address_type == 1 ? STEER_PV1_ENDPOINT_IPV4 :
               r->address_type == 3 ? STEER_PV1_ENDPOINT_IPV6 : STEER_PV1_ENDPOINT_DOMAIN,
        .address = {r->address, (uint32_t)r->address_length}, .port = r->port};
    struct steer_policy_input in = {flow.generation, flow.inbound_id, flow.principal_id, &dest};
    struct steer_policy_decision decision;
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = htons(r->port),
                             .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_port = htons(r->port),
                              .sin6_addr = in6addr_loopback};
    const struct sockaddr *addr = (const struct sockaddr *)&v4;
    socklen_t len = sizeof v4;
    if (r->address_type == 3 && !memcmp(r->address,&v6.sin6_addr,16)) {
        addr = (const struct sockaddr *)&v6; len = sizeof v6;
    } else if (!(r->address_type == 1 && !memcmp(r->address,&v4.sin_addr,4)) &&
               !(r->address_type == 2 && r->address_length == 16 &&
                 !memcmp(r->address,"destination.test",16))) return 0;
    if (steer_policy_evaluate(c->generation->policy,&in,&decision).code ||
        decision.action != STEER_POLICY_DIRECT) return 0;
    *s = (struct mux_peer){.client=c,.id=f->id,.target=*r,.fd=-1};
    int kind = r->command == 1 ? SOCK_STREAM : SOCK_DGRAM;
    s->fd = socket(addr->sa_family,kind|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (s->fd < 0) return 0;
    if (connect(s->fd,addr,len)) {
        if (errno != EINPROGRESS) { mux_close(s); return 0; }
        s->connecting = 1;
    }
    return 1;
}
static void mux_pump(struct client *c);

static void mux_send(struct client *c, uint16_t id, size_t n, int error)
{
    for (unsigned i = 0; i < MUX_SESSIONS; ++i) mux_detach(c->mux->peers+i);
    uint8_t *p = view(c,1);
    if (!p) return;
    size_t head = vl_frame_reply(id,n,error,p,8);
    if (!head) { close_client(c); return; }
    (void)submit(&c->directions[1],c->down,1,0,(uint32_t)(n+head));
}
static void mux_event(struct loop *l, int fd, uint32_t events, void *arg)
{
    struct mux_peer *s = arg;
    struct client *c = s->client;
    (void)l;
    if (c->phase != VL_MUX || !s->armed || fd != s->fd) return;
    if (s->connecting) {
        int error;
        socklen_t len = sizeof error;
        if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) || error) goto fail;
        s->connecting = 0;
    }
    if (s->len && (events & EPOLLOUT)) {
        ssize_t n;
        do { n = send(fd,s->bytes+s->off,s->len,MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
        if (n <= 0) {
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
            goto fail;
        }
        if (s->target.command == 2 && (size_t)n != s->len) goto fail;
        s->len -= (size_t)n; s->off += (size_t)n;
        if (!s->len && s->ending) mux_close(s);
        mux_pump(c);
        return;
    }
    if (events & (EPOLLIN|EPOLLHUP|EPOLLERR)) {
        uint8_t *p = view(c,1);
        ssize_t n;
        if (!p) return;
        do { n = recv(fd,p+8,VL_PACKET_LIMIT,s->target.command == 2 ? MSG_TRUNC : 0); }
        while (n < 0 && errno == EINTR);
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n < 0 || n > VL_PACKET_LIMIT) goto fail;
        if (!n) mux_close(s);
        mux_send(c,s->id,(size_t)n,0);
        return;
    }
    mux_pump(c);
    return;
fail:
    mux_close(s);
    mux_send(c,s->id,0,1);
}

static void mux_pump(struct client *c)
{
    struct direction *up = c->directions;
    if (c->directions[1].pending) return;
    if (!up->pending) {
        uint8_t *p = view(c,0);
        if (!p) return;
        int blocked = 0;
        while (c->input_length) {
            struct vl_frame f;
            enum vl_result rc = vl_frame_parse(p+c->input_offset,c->input_length,&f);
            if (rc == VL_MORE) break;
            if (rc != VL_DONE) { close_client(c); return; }
            struct mux_peer *s = NULL, *empty = NULL;
            for (unsigned i = 0; i < MUX_SESSIONS; ++i) {
                struct mux_peer *it = c->mux->peers+i;
                if (it->fd < 0) empty = it;
                else if (it->id == f.id) s = it;
            }
            if (s && s->len && f.payload.size && f.status != VL_NEW) { blocked = 1; break; }
            c->input_offset += (uint32_t)f.payload.consumed;
            c->input_length -= (uint32_t)f.payload.consumed;
            if (f.status == VL_PING) continue;
            if (f.status == VL_NEW) {
                if (s) { close_client(c); return; }
                if (!empty || !mux_connect(c,empty,&f)) { mux_send(c,f.id,0,1); return; }
                s = empty;
            } else if (!s) {
                if (f.status == VL_END) continue;
                mux_send(c,f.id,0,1); return;
            } else if (s->ending || (f.target.command &&
                (f.target.command != s->target.command || f.target.port != s->target.port ||
                 f.target.address_type != s->target.address_type ||
                 f.target.address_length != s->target.address_length ||
                 memcmp(f.target.address,s->target.address,f.target.address_length)))) {
                mux_close(s); mux_send(c,f.id,0,1); return;
            }
            if (f.payload.size) {
                memcpy(s->bytes,f.payload.data,f.payload.size);
                s->off = 0; s->len = f.payload.size;
            }
            if (f.status == VL_END) {
                s->ending = 1;
                if (!s->len || f.error) mux_close(s);
            }
        }
        if (!blocked) {
            if (c->input_length >= c->host->chunk) { close_client(c); return; }
            if (c->input_offset) memmove(p,p+c->input_offset,c->input_length);
            c->input_offset = 0;
            if (!submit(up,c->down,0,c->input_length,c->host->chunk-c->input_length)) return;
        }
    }
    for (unsigned i = 0; i < MUX_SESSIONS; ++i) {
        struct mux_peer *s = c->mux->peers+i;
        if (s->fd < 0) continue;
        uint32_t events = EPOLLIN | ((s->connecting || s->len) ? EPOLLOUT : 0);
        int rc = s->armed ? loop_fd_mod(c->host->loop,s->fd,events) :
                            loop_fd_add(c->host->loop,s->fd,events,mux_event,s);
        if (rc) { close_client(c); return; }
        s->armed = 1;
    }
}
static void mux_start(struct client *c)
{
    c->mux = calloc(1,sizeof *c->mux);
    if (!c->mux) { close_client(c); return; }
    for (unsigned i = 0; i < MUX_SESSIONS; ++i) c->mux->peers[i].fd = -1;
    c->codec.reply_length = vl_response_encode(c->codec.reply,sizeof c->codec.reply);
    reply(c,VL_MUX);
}
