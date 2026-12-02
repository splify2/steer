/* Package-level regression, run with tests/vless-plain-upload.sh PACKAGE.
 * A small TCP window forces a short send and EAGAIN in the real net1 outq.
 * Do not give the peer any receive credit until room() closes. */
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "stack.h"
#include "vldial.h"

static const struct dialer_ops *const ops = &vless_dialer;
static struct vless_node node = {.host="127.0.0.1", .type="tcp", .security="none",
                                 .uuid="00000000-0000-4000-8000-000000000001"};
static struct vl_sess s;
static unsigned char expected[2 * OUTQ_HIWAT], chunk[65536];

/* The baseline (no plain large writes) must fail the one positive assertion. */
static void check_scope(void) {
    assert(ops->up_max(&node, &s) >= sizeof(chunk));
    s.header_sent = 0;
    assert(!ops->up_max(&node, &s));
    s.header_sent = 1;
    s.t.link.plain = 0;
    assert(!ops->up_max(&node, &s));  /* TLS, including Reality */
    s.t.link.plain = 1;
    strcpy(node.flow, "xtls-rprx-vision");
    assert(!ops->up_max(&node, &s));
    node.flow[0] = 0;
    s.t.enc = (void *)&node;          /* non-NULL only; never dereferenced */
    assert(!ops->up_max(&node, &s));
    s.t.enc = NULL;
    const struct transport_ops *tcp = s.t.fr;
    struct transport_ops framed_ops = {0};
    const char *framed[] = {"ws", "httpupgrade", "grpc", "xhttp"};
    for (size_t i = 0; i < sizeof(framed)/sizeof(*framed); ++i) {
        strcpy(node.type, framed[i]);
        framed_ops.name = framed[i];  /* no pre-existing transport big_write capability */
        s.t.fr = &framed_ops;
        assert(!ops->up_max(&node, &s));  /* no new opt-in; xhttp has its own existing capability */
    }
    s.t.fr = tcp;
    strcpy(node.type, "tcp");
}

int main(void) {
    alarm(12);
    int ls = socket(AF_INET, SOCK_STREAM, 0), small = 4096;
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t len = sizeof(addr);
    assert(ls >= 0 && !setsockopt(ls, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)));
    assert(!bind(ls, (struct sockaddr *)&addr, len) && !listen(ls, 1));
    assert(!getsockname(ls, (struct sockaddr *)&addr, &len));
    node.port = ntohs(addr.sin_port);
    struct flow_key key = {.dst=htonl(INADDR_LOOPBACK), .dport=80};
    assert(!ops->flow_open(&node, &s, &key, 0) && !ops->connect(&node, &s, 2));
    int peer = accept(ls, NULL, NULL), fd = ops->fd(&s);
    assert(peer >= 0 && !setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)));
    close(ls);
    assert(!ops->up_max(&node, &s));
    assert(ops->send(&node, &s, &key, 0, NULL, 0) == SEND_OK);
    unsigned char header[26];
    assert(recv(peer, header, sizeof(header), MSG_WAITALL) == sizeof(header));
    assert(!ops->up_max(&node, &s)); /* header alone is not enough: handshake writes may block */
    ops->live(&s);
    check_scope();
    /* Position-dependent payload; re-use (overwrite) the caller's scratch buffer. */
    uint32_t v = 1;
    for (size_t i = 0; i < sizeof(expected); ++i) {
        v = 1664525u * v + 1013904223u;
        expected[i] = v >> 24;
    }
    size_t sent = 0, partial = 0;
    long room;
    while ((room = ops->room(&node, &s)) != 0) {
        size_t n = room < 0 || (size_t)room > sizeof(chunk) ? sizeof(chunk) : (size_t)room;
        assert(sent + n <= sizeof(expected));
        memcpy(chunk, expected + sent, n);
        size_t old = ops->out_pending(&node, &s);
        assert(ops->send(&node, &s, &key, 0, chunk, n) == SEND_OK);
        memset(chunk, 0x5a, n);
        size_t pending = ops->out_pending(&node, &s);
        if (!old && pending && pending < n) partial = n - pending;
        assert(pending <= OUTQ_HIWAT);
        sent += n;
    }
    assert(partial && ops->out_pending(&node, &s) == OUTQ_HIWAT);
    assert(ops->out_flush(&node, &s) == 1);   /* would block, not fatal */
    const struct stack_flow_extensions *ext = vless_flow_extensions();
    assert(ext->shutdown_write(NULL, &node, &s) == SEND_AGAIN);
    size_t got = 0;
    int fin = 0;
    for (;;) {
        if (!fin) {
            int r = ext->shutdown_write(NULL, &node, &s);
            assert(r == SEND_OK || r == SEND_AGAIN);
            fin = r == SEND_OK;
        }
        ssize_t r = recv(peer, chunk, sizeof(chunk), MSG_DONTWAIT);
        if (!r) break;
        if (r < 0) {
            assert(errno == EAGAIN || errno == EWOULDBLOCK);
            struct pollfd fds[] = {{peer, POLLIN, 0}, {fin ? -1 : fd, POLLOUT, 0}};
            assert(poll(fds, 2, 2000) > 0);
            continue;
        }
        assert(got + (size_t)r <= sent && !memcmp(chunk, expected + got, r));
        got += r;
    }
    assert(fin && got == sent && !ops->out_pending(&node, &s));
    assert(ext->shutdown_write(NULL, &node, &s) == SEND_OK);
    assert(!ops->up_max(&node, &s) && ops->send(&node, &s, &key, 0, chunk, 1) == SEND_FATAL);
    close(peer);
    ops->close(&s);
    ops->clear(&s);
    printf("PASS: short write %zu, pending %d, %zu bytes intact before peer EOF\n", partial, OUTQ_HIWAT, got);
    return 0;
}
