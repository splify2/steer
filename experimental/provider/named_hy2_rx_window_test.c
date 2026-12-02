/* SPDX-License-Identifier: GPL-3.0-only */
/* Public boundary test: transport callbacks captured by a fake qc_open.
 * Compile the real HY2 owner separately. No struct layout/production test API. */
#include "hy2_tcp_client.h"
#include "quic.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { W=65536, AUTH=0, TCP=4 };
struct qc { struct qc_ops cb; void *user; };
struct qc_tls { int live; };
static struct qc q;
static struct qc_tls tls;
static struct steer_hy2_tcp *flow;
static int streams, payload, deny_alloc, deny_grant;
static unsigned grants, attempts, flushes;
static size_t read_bytes, received, credit, framing;
static uint8_t bytes[6*W], out[2*W];


/* Only the native HY2 object uses this allocator in the test. */
void *fixture_malloc(size_t n) {
    if(n!=W) return malloc(n);
    assert(!attempts++);
    if(deny_alloc) {errno=ENOMEM;return NULL;}
    void *p=malloc(n);assert(p);return p;
}
struct qc_tls *qc_tls_new(int insecure,const uint8_t *pem,size_t n,const char *file) {
    assert(!insecure && !file && n==1 && *pem=='x' && !tls.live);tls.live=1;return &tls;
}
void qc_tls_free(struct qc_tls *t) { assert(t==&tls && tls.live);tls.live=0; }
int qc_open(const struct qc_cfg *cfg,const struct qc_ops *ops,void *user,struct qc **result) {
    assert(!attempts && cfg->tls==&tls && cfg->flow_manual && cfg->max_data==2*W && cfg->max_stream_data==W);
    q.cb=*ops;q.user=user;*result=&q;return 0;
}
int qc_timeout_ms(struct qc *p) {assert(p==&q);return -1;}
int qc_on_readable(struct qc *p) {(void)p;abort();}
int qc_on_timer(struct qc *p) {(void)p;abort();}
int qc_stream_open_uni(struct qc *p,int64_t *sid) {assert(p==&q);*sid=2;return 0;}
int qc_stream_open(struct qc *p,int64_t *sid) {assert(p==&q && streams<2);*sid=4*streams++;return 0;}
ssize_t qc_stream_send(struct qc *p,int64_t sid,const uint8_t *d,size_t n,int fin) {
    assert(p==&q && d && n && (sid==AUTH||sid==2||sid==TCP) && fin==(sid==AUTH)); return n;
}
void qc_stream_consumed(struct qc *p,int64_t sid,size_t n) {
    assert(p==&q);if(payload) {assert(sid==TCP);credit+=n;} else framing+=n;
}
int qc_stream_grow_rx(struct qc *p,int64_t sid,size_t n) {
    assert(p==&q && sid==TCP && n==W && attempts==1 && !deny_alloc && !grants++);
    return deny_grant?-1:0;
}
void qc_flush_credit(struct qc *p) { assert(p==&q);flushes++; }
size_t qc_stream_buffered(const struct qc *p,int64_t sid) {assert(p==&q && sid==TCP);return 0;}
unsigned qc_stream_terminal_flags(const struct qc *p,int64_t sid) {(void)p;(void)sid;abort();}
int qc_stream_terminal_tx_acked(const struct qc *p,int64_t sid) {(void)p;(void)sid;abort();}
size_t qc_datagram_max(const struct qc *p) {(void)p;abort();}
void qc_close(struct qc *p,uint64_t err) {assert(p==&q && !err);}
void qc_free(struct qc *p) {assert(p==&q);}

static void deliver(size_t n,int fin) {
    assert(received+n<=sizeof bytes);size_t prev=credit;
    q.cb.on_stream_data(q.user,TCP,bytes+received,n,fin);received+=n;
    assert(credit==prev); /* Receiving payload, even with FIN, is not consuming it. */
}
static void take(size_t n) {
    unsigned prev=flushes;
    assert(n && n<=sizeof out && steer_hy2_tcp_read(flow,out,n)==(ssize_t)n);
    assert(!memcmp(out,bytes+read_bytes,n));read_bytes+=n;
    assert(read_bytes==credit && prev+1==flushes);
}
static void failed(void) {
    assert(steer_hy2_tcp_state(flow)==STEER_HY2_UNAVAILABLE);
    assert(steer_hy2_tcp_read(flow,out,1)==-1 && credit==read_bytes);
}
/* The fake qc_tls_new rejects a second parse while the first context is live.
 * Exercise both destruction orders and the same busy contract as each backend. */
static void paired_profiles(const char *ca) {
    for(int first=0;first<2;first++) {
        struct steer_hy2_profile *views[2];
        assert(!steer_hy2_profile_prepare_pair(7,"127.0.0.1",443,"localhost",ca,"pw",&views[0],&views[1]));
        assert(views[0] && views[1] && views[0]!=views[1] && tls.live);
        steer_hy2_profile_retire(views[first]);
        assert(steer_hy2_profile_set_tcp_limit(views[first],24));
        assert(!steer_hy2_profile_destroy(views[first]) && tls.live);
        struct steer_hy2_profile *kept=views[1-first];
        assert(!steer_hy2_profile_set_tcp_limit(kept,24));
        assert(!steer_hy2_tcp_open(kept,7,"127.0.0.1",80,1,100,&flow));
        steer_hy2_profile_retire(kept);
        assert(steer_hy2_profile_destroy(kept) && tls.live);
        steer_hy2_tcp_destroy(flow);
        assert(!steer_hy2_profile_destroy(kept) && !tls.live);
    }
    struct steer_hy2_profile *a=(void *)&tls,*b=a;
    assert(steer_hy2_profile_prepare_pair(7,"127.0.0.1",443,"localhost","","pw",&a,&b) && !a && !b && !tls.live);
    assert(steer_hy2_profile_prepare_pair(7,"127.0.0.1",443,"localhost",ca,"pw",&a,&a) && !a && !tls.live);
    puts("PASS paired profiles: parse once, independent retire, last live owner retains trust in both orders");
}
int main(int argc,char **argv) {
    assert(argc==3); const char *test=argv[1];
    if(!strcmp(test,"paired")) { paired_profiles(argv[2]);return 0; }
    int early=!strcmp(test,"early-fin"), small=!strcmp(test,"initial+1"), big=!strcmp(test,"grown+1");
    deny_alloc=!strcmp(test,"oom")||!strcmp(test,"oom+1");deny_grant=!strcmp(test,"grant-fail");
    int exact=!strcmp(test,"exact");
    assert(exact||early||small||big||deny_alloc||deny_grant||!strcmp(test,"bulk"));
    unsigned seed=9871;for(size_t i=0;i<sizeof bytes;i++) {seed=1664525u*seed+1013904223u;bytes[i]=seed>>24;}
    struct steer_hy2_profile *profile;
    assert(!steer_hy2_profile_prepare(1,"127.0.0.1",443,"localhost",argv[2],"pw",&profile));
    assert(!steer_hy2_tcp_open(profile,1,"127.0.0.1",80,1,100,&flow));assert(q.user==flow);
    assert(steer_hy2_tcp_state(flow)==STEER_HY2_OPENING);
    q.cb.on_handshake(q.user);steer_hy2_tcp_drive(flow,2,0);
    /* HTTP/3 HEADERS: QPACK static :status name, literal '233'. TCPResponse OK, no padding. */
    static const uint8_t auth[]={1,8,0,0,0x5f,9,3,'2','3','3'}, response[]={0,0,0};
    q.cb.on_stream_data(q.user,AUTH,auth,sizeof auth,1);steer_hy2_tcp_drive(flow,3,0);
    assert(streams==2);q.cb.on_stream_data(q.user,TCP,response,sizeof response,0);
    assert(steer_hy2_tcp_state(flow)==STEER_HY2_READY && framing==sizeof auth+sizeof response);
    payload=1;assert(steer_hy2_tcp_read(flow,out,1)==-2);
    deliver(W,early);assert(!attempts && !grants && !credit && !flushes);
    if(small) {deliver(1,0);failed();}
    else if(exact) {take(W-1);assert(!attempts && !grants);take(1);assert(attempts==1 && grants==1);
        deliver(2*W,1);take(2*W);assert(!steer_hy2_tcp_read(flow,out,1));}
    else if(early) {take(W);assert(!attempts && !steer_hy2_tcp_read(flow,out,1));}
    else {
        take(W-7);deliver(W-7,0);assert(!attempts); /* unread interval wraps through index zero */
        if(deny_grant) {assert(steer_hy2_tcp_read(flow,out,11)==-1 && attempts==1 && grants==1);failed();}
        else {
            take(11);size_t capacity=deny_alloc?W:2*W;
            assert(attempts==1 && grants==(unsigned)!deny_alloc);
            deliver(capacity-(received-read_bytes),0);assert(steer_hy2_tcp_state(flow)==STEER_HY2_READY);
            if(big||!strcmp(test,"oom+1")) {deliver(1,0);failed();}
            else {take(capacity-77);deliver(capacity-77,0);deliver(0,1);take(capacity);
                assert(!steer_hy2_tcp_read(flow,out,1) && read_bytes==received && attempts==1);}
        }
    }
    steer_hy2_tcp_destroy(flow);assert(!steer_hy2_profile_destroy(profile) && !tls.live);
    printf("PASS %s bytes=%zu credit=%zu attempts=%u grant_calls=%u\n",test,read_bytes,credit,attempts,grants);
    return 0;
}
