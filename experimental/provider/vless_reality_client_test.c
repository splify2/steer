/* SPDX-License-Identifier: GPL-3.0-only */
/* stdin is a connected blocking socket. Reuse the shipped client and verify
 * that splitting the TLS record does not change the handshake transcript. */
#include "reality.h"
#include "tls13.h"
#include "vless_proto.h"
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include <poll.h>
#include <sys/socket.h>

static void send_all(const unsigned char *p, size_t n)
{
    while (n) {
        ssize_t sent = send(0,p,n,MSG_NOSIGNAL);
        assert(sent > 0);
        p += sent; n -= (size_t)sent;
    }
}
int main(int argc, char **argv)
{
    assert(argc == 7);
    struct reality_cfg config = {.sni=argv[1], .pbk=argv[2], .sid=argv[3],
                                  .fp="chrome", .pq=atoi(argv[6])};
    struct reality_state state;
    struct tls13 t = {0};
    unsigned char h[8192], uuid[16], ip[] = {127,0,0,1}, buf[512], reply[512];
    size_t n, got, have = 0;
    assert(!reality_build_hello(&config,&state,h,sizeof h,&n));
    struct tls13_auth auth = {.reality_key=state.authkey, .mlkem_dk=state.pq ? state.mlkem_dk : NULL};
    for (size_t i = 5; i < n;) {
        size_t count = i == 5 ? 2 : n-i;
        unsigned char record[] = {22,3,1,(uint8_t)(count>>8),(uint8_t)count};
        send_all(record,5); send_all(h+i,count);
        i += count;
    }
    assert(!tls13_handshake_auth(&t,0,h,n,state.priv,&auth));
    assert(!vless_uuid_parse(argv[4],uuid));
    n = vless_build_request(uuid,VLESS_CMD_TCP,NULL,ip,(uint16_t)atoi(argv[5]),NULL,buf,sizeof buf);
    assert(n && n+6 <= sizeof buf);
    memcpy(buf+n,"sample",6);
    assert(!tls13_write(&t,buf,n+6));
    while (have < 8) {
        struct pollfd fd = {.fd=0, .events=POLLIN};
        assert(tls13_has_record(&t) || poll(&fd,1,3000) == 1);
        assert(!tls13_read(&t,reply+have,sizeof reply-have,&got));
        have += got;
    }
    assert(have == 8 && !memcmp(reply,"\0\0sample",8));
    tls13_free(&t);
    return 0;
}
