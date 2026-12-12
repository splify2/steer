/* Проверяем принимающую сторону хаба на настоящей пачке из Go.
 * Только последнее устройство подменено парой датаграммных сокетов. */
#define _GNU_SOURCE
#include "xshub.c"

int xs_interop_route(struct xs_session *s, const struct xs_conf *c,
                     const uint8_t *batch, size_t n, const uint8_t *want, size_t size) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, pair)) return -1;
    g_conf = *c;
    xs_router_build(&g_router, g_conf.peer, g_conf.peer_n);
    struct tun_dev tun = { .fd = pair[0] };
    struct v2_peer from = {0};
    from.s.peer = s->peer;
    struct v2_table table = { .tun = &tun, .from = &from };
    uint8_t got[XS_MTU_DEF];
    int ok = !xs_batch_iter(batch, n, v2_frame, &table) &&
             recv(pair[1], got, sizeof(got), 0) == (ssize_t)size && !memcmp(got, want, size) &&
             recv(pair[1], got, sizeof(got), 0) < 0 && errno == EAGAIN;
    close(pair[0]);
    close(pair[1]);
    return ok ? 0 : -1;
}
