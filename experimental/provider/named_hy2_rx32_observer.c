/* Diagnostic Full ONLY. One owner, 32 simultaneously live, distinct target ports.
 * Wrap only external boundaries; neither production structure is inspected. */
#include "hy2_tcp_client.h"
#include "quic.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef NDEBUG
#error RX32 observer requires assertions
#endif

#define W 65536u
struct lane {
    unsigned port, grows, attempts, eof;
    struct steer_hy2_tcp *flow;
    struct qc *q;
    size_t read, base, extra;
};
static struct lane lanes[32];
static _Thread_local struct lane *opening, *reading;
static unsigned count;
static void event(struct lane *s, const char *tag, size_t n) {
    FILE *fd=fopen(getenv("RX32_EVENTS"),"a"); assert(fd);
    assert(fprintf(fd,"%u %s %zu\n",s->port,tag,n)>0); assert(!fclose(fd));
}
static struct lane *lookup(struct steer_hy2_tcp *f) {
    for (unsigned i=0;i<count;i++) if (lanes[i].flow==f) return lanes+i;
    abort();
}
int __real_steer_hy2_tcp_open(struct steer_hy2_profile *,uint64_t,const char *,uint16_t,uint64_t,uint64_t,struct steer_hy2_tcp **);
int __wrap_steer_hy2_tcp_open(struct steer_hy2_profile *p,uint64_t g,const char *t,uint16_t port,uint64_t now,uint64_t end,struct steer_hy2_tcp **out) {
    assert(!opening && count<32); struct lane *s=&lanes[count++]; opening=s; s->port=port;
    int rc=__real_steer_hy2_tcp_open(p,g,t,port,now,end,out);
    assert(!rc && s->flow==*out && s->base && s->q); event(s,"object",s->base); opening=NULL; return rc;
}
void *rx32_calloc(size_t n,size_t z) {
    void *p=calloc(n,z);
    if (opening && !opening->flow) {assert(n==1 && p); opening->flow=p; opening->base=z;}
    return p;
}
void *rx32_malloc(size_t n) {
    if(reading && n==W && !reading->extra) {
        struct lane *s=reading;
        assert(!s->attempts++ && s->read<W); event(s,"before_attempt_read",s->read);
        if ((unsigned)atoi(getenv("RX32_OOM_PORT"))==s->port) {event(s,"deny",n);errno=ENOMEM;return NULL;}
        void *p=malloc(n);assert(p);s->extra=n;event(s,"grow_alloc",n);return p;
    }
    void *p=malloc(n);
    if (opening && !opening->q) assert(n!=W); /* initial window is inline */
    return p;
}
int __real_qc_open(const struct qc_cfg *,const struct qc_ops *,void *,struct qc **);
int __wrap_qc_open(const struct qc_cfg *c,const struct qc_ops *o,void *user,struct qc **q) {
    struct lane *s=opening; assert(s && s->flow==user && c->flow_manual && c->max_stream_data==W && c->max_data==2*W);
    /* No allocation inside QUIC is part of the outer HY2 object/ring. */
    opening=NULL; int rc=__real_qc_open(c,o,user,q); opening=s; assert(!rc);s->q=*q;return rc;
}
#ifndef RX32_FIXED
int __real_qc_stream_grow_rx(struct qc *,int64_t,size_t);
int __wrap_qc_stream_grow_rx(struct qc *q,int64_t sid,size_t n) {
    struct lane *s=reading; assert(s && s->q==q && sid==4 && n==W && !s->grows++ && s->extra==n);
    int rc=__real_qc_stream_grow_rx(q,sid,n); assert(!rc);event(s,"grant",n);return rc;
}
#endif
ssize_t __real_steer_hy2_tcp_read(struct steer_hy2_tcp *,void *,size_t);
ssize_t __wrap_steer_hy2_tcp_read(struct steer_hy2_tcp *f,void *out,size_t cap) {
    assert(!reading);struct lane *s=lookup(f);reading=s;unsigned prev=s->attempts;
    ssize_t n=__real_steer_hy2_tcp_read(f,out,cap);reading=NULL;
    if(n>0) s->read+=(size_t)n;
    if(prev!=s->attempts) {assert(n>0 && s->read>=W);event(s,"cross_read",s->read);}
    if(!n && !s->eof++) event(s,"eof",s->read);
    return n;
}
void __real_steer_hy2_tcp_destroy(struct steer_hy2_tcp *);
void __wrap_steer_hy2_tcp_destroy(struct steer_hy2_tcp *f) {
    if(!f) { __real_steer_hy2_tcp_destroy(NULL); return; }
    struct lane *s=lookup(f);event(s,"destroy",s->read); __real_steer_hy2_tcp_destroy(f);s->flow=NULL;
}
