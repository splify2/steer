/* SPDX-License-Identifier: GPL-3.0-only */
/* Production dialer against a disposable D1 listener and loopback echo. */
#include "vldial.h"
#include <arpa/inet.h>
#include <assert.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct expected {
    unsigned char data[12289];
    size_t length, received;
    int udp;
};
static int compare(void *arg, const unsigned char *p, size_t n)
{
    struct expected *e = arg;
    assert(n && n <= e->length-e->received);
    assert(!e->udp || n == e->length);
    assert(!memcmp(e->data+e->received,p,n));
    e->received += n;
    return 0;
}
static void exchange(const struct vless_node *node, int port, int udp)
{
    const struct dialer_ops *ops = &vless_dialer;
    struct flow_key key = {.dst=htonl(INADDR_LOOPBACK), .dport=(uint16_t)port};
    struct vl_sess *s = calloc(1,sizeof *s);
    struct expected e = {.udp=udp};
    assert(s && !ops->flow_open(node,s,&key,udp));
    assert(!ops->connect(node,s,4));
    assert(s->t.enc && (!udp || s->xudp));
    struct pollfd poller = {.fd=ops->fd(s),.events=POLLIN};
    for (unsigned round = 0; round < 4; ++round) {
        e.length = !round ? 1 : udp ? 1024+round : sizeof e.data-round;
        e.received = 0;
        for (size_t i = 0; i < e.length; ++i) e.data[i] = (unsigned char)(i*97+round);
        unsigned char frame[sizeof e.data + 2];
        size_t length = udp ? ops->dgram_frame(e.data,e.length,frame,sizeof frame) : e.length;
        assert(length && ops->send(node,s,&key,udp,udp ? frame : e.data,length) == SEND_OK);
        while (e.received < e.length) {
            unsigned char buf[32768];
            const unsigned char *data;
            size_t n;
            assert(ops->has_data(s) || poll(&poller,1,4000) == 1);
            assert(!ops->read(s,buf,sizeof buf,&data,&n));
            if (n) assert(!ops->deliver(node,s,udp,data,n,compare,&e));
        }
    }
    assert(s->vis.recv_done && s->vis.recv_uuid_seen && !s->vis.recv_direct);
    ops->close(s);
    free(s);
}
int main(int argc, char **argv)
{
    struct vless_node node = {.host="127.0.0.1", .type="tcp", .flow="xtls-rprx-vision",
                              .fp="chrome", .sni="origin.test", .sid="aabb334455668899"};
    assert(argc == 8 && strlen(argv[4]) == 36 && strlen(argv[6]) < sizeof node.security);
    alarm(12);
    node.port = (uint16_t)atoi(argv[1]);
    strcpy(node.uuid,argv[4]);
    node.encryption = argv[5];
    strcpy(node.security,argv[6]);
    if (!strcmp(node.security,"reality")) {
        assert(strlen(argv[7]) < sizeof node.pbk);
        strcpy(node.pbk,argv[7]);
    } else if (!strcmp(node.security,"tls")) node.pcs = argv[7];
    else assert(!strcmp(node.security,"none"));
    exchange(&node,atoi(argv[2]),0);
    exchange(&node,atoi(argv[3]),1);
    return 0;
}
