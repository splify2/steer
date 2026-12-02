/* SPDX-License-Identifier: GPL-3.0-only */
/* Single-connection loopback peer for named_hy2_terminal_test.py. The independent
 * CLI handles the HTTP interop test. This peer controls real QUIC frame order. */
#include "quic.h"
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

struct peer {
    struct qc *q;
    size_t input;
    int auth, opened;
};
static void data(void *user,int64_t sid,const uint8_t *d,size_t n,int fin) {
    struct peer *p=user;
    (void)d;
    if(sid==0 && fin) p->auth=1;
    if(sid==4) {
        p->input+=n;
        printf("RX %zu %d\n",p->input,fin);
    }
}
static void closed(void *user,int reason,const char *why) {
    (void)reason;(void)why;
    ((struct peer *)user)->q=NULL;
}
static int admitted(void *user,struct qc *q,struct qc_ops *ops,void **out) {
    struct peer *p=user;
    assert(!p->q && !p->opened);
    p->q=q;*out=p;
    *ops=(struct qc_ops){.on_stream_data=data,.on_closed=closed};
    return 0;
}
static size_t load(const char *path,uint8_t *buf,size_t cap) {
    FILE *f=fopen(path,"rb");assert(f);
    size_t n=fread(buf,1,cap,f);assert(n && n<cap && feof(f));
    assert(!fclose(f));return n;
}
int main(int argc,char **argv) {
    assert(argc==3);
    uint8_t cert[8192],key[8192],tail[32768];
    memset(tail,'T',sizeof tail);
    setvbuf(stdout,NULL,_IONBF,0);
    struct peer p={0};
    struct qc_endpoint_cfg cfg={.max_connections=1,.flow_manual=1,
        .server={.bind_host="127.0.0.1",.alpn="h3",.max_stream_data=512,.idle_ms=15000,
                 .cert_der=cert,.cert_n=load(argv[1],cert,sizeof cert),
                 .key_der=key,.key_n=load(argv[2],key,sizeof key)}};
    struct qc_endpoint *ep=NULL;
    assert(!qc_endpoint_open(&cfg,&(struct qc_endpoint_ops){admitted},&p,&ep));
    printf("PORT %u\n",qc_endpoint_port(ep));
    struct pollfd fd[]={{qc_endpoint_fd(ep),POLLIN,0},{STDIN_FILENO,POLLIN,0}};
    for(;;) {
        assert(poll(fd,2,qc_endpoint_timeout_ms(ep))>=0);
        if(fd[0].revents) assert(!qc_endpoint_on_readable(ep));
        if(!qc_endpoint_timeout_ms(ep)) assert(!qc_endpoint_on_timer(ep));
        if(p.auth==1) {
            static const uint8_t status[]={1,8,0,0,0x5f,9,3,'2','3','3'}; /* H3 HEADERS :status=233 */
            assert(qc_stream_send(p.q,0,status,sizeof status,1)==sizeof status);p.auth=2;
        }
        if(p.input && !p.opened) {
            static const uint8_t ok[]={0,0,0}; /* TCPResponse OK, empty message and padding */
            assert(qc_stream_send(p.q,4,ok,sizeof ok,0)==sizeof ok);p.opened=1;
        }
        if(fd[1].revents) {
            char cmd;
            if(read(STDIN_FILENO,&cmd,1)==0) break;
            assert(p.q && p.opened);
            if(cmd=='R') assert(!qc_stream_reset(p.q,4,0));
            else if(cmd=='S' || cmd=='X') assert(!qc_stream_stop_receive(p.q,4,cmd=='S'?0:7));
            else if(cmd=='F') assert(qc_stream_send(p.q,4,tail,sizeof tail,1)==sizeof tail);
            else assert(0);
        }
    }
    qc_endpoint_free(ep);return 0;
}
