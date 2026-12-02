/* Standalone lower-layer gate, no test wrappers on the TLS/crypto/native path. */
#include "buffers.h"
#include "loop.h"
#include "prototype_resources.h"
#include "vless/outbound.h"
#include "native_stream_backend.h"
#include "tls_stream_backend.h"
#include "vless_stream_backend.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK 16384u
#define UP 65539u
#define DOWN 98317u
enum phase {OPENING, SECOND, WRITING, READING, DRAINING};
struct gate {
    enum phase phase;
    struct loop *loop;
    struct loop_timer *work;
    struct steer_pv1_host *buffers;
    struct steer_pv1_buffer *buf;
    struct steer_pv1_stream_ref stream,first;
    const struct steer_pv1_flow_metadata *flow;
    unsigned second_code;uint64_t charged;uint32_t objects;
    struct steer_pv1_async_start pending;
    struct steer_draft_stream_routes *routes;
    struct steer_draft_vless_stream_backend *vless;
    struct steer_draft_tls_stream_backend *tls;
    struct steer_draft_native_stream_backend *direct;
    struct steer_draft_host_worker *worker;
    unsigned code,n,pos,submitted;
    int ready,vless_done,tls_done,native_done,workers_done;
    const char *mode;
};
static void wake(struct gate *g){loop_timer_set(g->work,0);}
#define FINAL(name,field) static void name(void *arg){struct gate *g=arg;assert(!g->field);g->field=1;wake(g);}
FINAL(vless_final,vless_done) FINAL(tls_final,tls_done) FINAL(native_final,native_done) FINAL(worker_final,workers_done)
static struct steer_pv1_error select_vless(void *arg,const struct steer_pv1_flow_metadata *flow,uint32_t *index){
    (void)arg;assert(flow->generation==7);*index=0;return (struct steer_pv1_error){0,0};
}
static void opened(void *arg,struct steer_pv1_error e,struct steer_pv1_stream_ref s,
    const struct steer_pv1_endpoint *bound,const struct steer_pv1_endpoint *peer,const struct steer_pv1_stream_open_diagnostic *diagnostic){
    struct gate *g=arg;assert(!g->ready&&!bound&&!peer&&diagnostic);g->stream=s;g->code=e.code;g->ready=1;wake(g);
}
static uint8_t pattern(unsigned i,unsigned salt){return (uint8_t)(i*13u+(i>>7)+(i>>15)*31u+salt);}
static void io(void *arg,struct steer_pv1_error e,struct steer_pv1_buffer *b,uint32_t n){
    struct gate *g=arg;assert(!g->ready&&!e.code&&b==g->buf&&n&&n<=g->submitted);g->ready=1;g->n=n;wake(g);
}
static void step(struct loop *l,struct loop_timer *t,void *arg){
    struct gate *g=arg;(void)t;
    if(g->phase==DRAINING){
        if(g->vless&&g->vless_done){assert(!steer_draft_vless_stream_backend_destroy(g->vless).code);g->vless=NULL;}
        if(g->tls&&g->tls_done){assert(!g->vless&&!steer_draft_tls_stream_backend_destroy(g->tls).code);g->tls=NULL;
            assert(!steer_draft_native_stream_backend_retire(g->direct).code);steer_draft_host_worker_stop(g->worker);}
        if(g->native_done&&g->workers_done){assert(!steer_draft_native_stream_backend_destroy(g->direct).code);
            assert(!steer_draft_host_worker_destroy(g->worker).code);loop_stop(l,0);}return;
    }
    if(!g->ready)return;
    g->ready=0;g->pending.operation.api->release(g->pending.operation.handle);
    struct steer_pv1_mut_span s;assert(!steer_draft_buffers_api()->writable(g->buffers,g->buf,&s).code);
    if(g->phase==OPENING&&!strcmp(g->mode,"pool")){
        assert(!g->code&&g->stream.handle);g->first=g->stream;g->phase=SECOND;
        steer_draft_buffers_usage(g->buffers,&g->charged,&g->objects);
        g->pending=steer_draft_stream_route_open(g->routes,g->flow,((uint64_t)loop_now_ms()+8000)*1000000ULL,opened,g);
        assert(g->pending.disposition==STEER_PV1_PENDING);
        assert(!steer_draft_vless_stream_backend_retire(g->vless).code&&!steer_draft_tls_stream_backend_retire(g->tls).code);
        return;
    }
    if(g->phase==SECOND){
        assert(!g->stream.handle&&!g->stream.api&&g->code==STEER_PV1_RESOURCE_EXHAUSTED);
        g->second_code=g->code;g->stream=g->first;g->code=0;g->phase=WRITING;
    }else if(g->phase==OPENING){
        if(strcmp(g->mode,"ok")){
            assert(!g->stream.handle&&!g->stream.api);
            if(!strcmp(g->mode,"auth"))assert(g->code==STEER_PV1_AUTH_FAILED);
            else {assert(!strcmp(g->mode,"plain"));assert(g->code==STEER_PV1_IO||g->code==STEER_PV1_PROTOCOL);}
            goto drain;
        }
        assert(!g->code&&g->stream.handle);g->phase=WRITING;
    }else if(g->phase==WRITING){g->pos+=g->n;if(g->pos==UP){g->pos=0;g->phase=READING;}}
    else{for(unsigned i=0;i<g->n;i++)assert(s.data[i]==pattern(g->pos+i,137));g->pos+=g->n;
        if(g->pos==DOWN){g->stream.api->close(g->stream.handle);assert(!g->stream.api->release(g->stream.handle).code);goto drain;}}
    if(g->phase==WRITING){g->submitted=UP-g->pos;if(g->submitted>CHUNK)g->submitted=CHUNK;
        for(unsigned i=0;i<g->submitted;i++)s.data[i]=pattern(g->pos+i,19);
        g->pending=g->stream.api->write(g->stream.handle,g->buf,0,g->submitted,io,g);
    }else{g->submitted=DOWN-g->pos;if(g->submitted>CHUNK)g->submitted=CHUNK;
        g->pending=g->stream.api->read(g->stream.handle,g->buf,0,g->submitted,io,g);}
    assert(g->pending.disposition==STEER_PV1_PENDING);return;
drain:
    assert(!steer_draft_stream_routes_destroy(g->routes).code);g->phase=DRAINING;wake(g);
}
static struct steer_pv1_span span(const char *s){return (struct steer_pv1_span){(const uint8_t *)s,(uint32_t)strlen(s)};}
int main(int argc,char **argv){
    assert(argc==6);struct gate g={.mode=argv[5]};
    unsigned char pem[65537];FILE *f=fopen(argv[1],"rb");assert(f);size_t n=fread(pem,1,sizeof pem,f);assert(feof(f)&&!ferror(f)&&n&&n<sizeof pem);fclose(f);
    struct steer_pv1_span ca={pem,(uint32_t)n};struct steer_draft_named_tls *p=NULL;
    const char *bad[]={"", "a,b", "*.invalid", "a..b", "127.0.0.1", "bad-.name", "-bad"};
    for(size_t i=0;i<sizeof bad/sizeof *bad;i++)assert(steer_draft_named_tls_prepare(span(bad[i]),ca,&p).code&&!p);
    assert(steer_draft_named_tls_prepare((struct steer_pv1_span){(const uint8_t *)"a\0b",3},ca,&p).code&&!p);
    assert(steer_draft_named_tls_prepare(span(argv[2]),span("invalid CA"),&p).code&&!p);
    unsigned char *mixed=malloc(2*n);assert(mixed);memcpy(mixed,pem,n);memcpy(mixed+n,pem,n);
    assert(steer_draft_named_tls_prepare(span(argv[2]),(struct steer_pv1_span){mixed,(uint32_t)(2*n)},&p).code&&!p);
    free(mixed);assert(steer_draft_named_tls_prepare(span(argv[2]),(struct steer_pv1_span){pem,65537},&p).code&&!p);
    assert(!steer_draft_named_tls_prepare(span(argv[2]),ca,&p).code&&p);steer_draft_named_tls_discard(p);
    assert(!steer_draft_named_tls_prepare(span(argv[2]),ca,&p).code&&p);memset(pem,0,sizeof pem);
    g.loop=loop_new();g.work=loop_timer_new(g.loop,step,&g);assert(g.work);
    struct steer_draft_buffer_limits limits={1048576,64,1};
    /* Mirror the real 48-profile pool, not its free/idle state. */
    struct steer_pv1_buffer *held[96]={0};int pool=!strcmp(g.mode,"pool");
    if(pool){limits=steer_draft_prototype_buffer_limits(48,CHUNK,0);
        limits.max_buffers+=32;limits.max_bytes+=32*(VL_REQUEST_TCP_MAX+256ULL);}
    const struct steer_pv1_buffer_api *ba=steer_draft_buffers_api();assert(!steer_draft_buffers_create(&limits,NULL,&g.buffers).code);
    if(pool)for(unsigned i=0;i<96;i++)assert(!ba->allocate(g.buffers,CHUNK,&held[i]).code);
    /* Use an existing relay buffer in the boundary control. */
    if(pool)g.buf=held[0];else assert(!ba->allocate(g.buffers,CHUNK,&g.buf).code);
    struct steer_draft_stream_runtime *native;struct steer_draft_backend_runtime *wrap;
    assert(!steer_draft_stream_runtime_create(g.loop,g.buffers,8,32,262144,&native).code);
    assert(!steer_draft_backend_runtime_create(g.loop,8,32,262144,&wrap).code);
    assert(!steer_draft_native_stream_backend_create(g.loop,native,wrap,NULL,7,1,16,128,native_final,&g,&g.direct).code);
    const struct steer_draft_stream_binding *lower=steer_draft_native_stream_binding(g.direct);
    struct steer_draft_host_worker_limits wl={1,4,65536,131072};assert(!steer_draft_host_worker_create(g.loop,&wl,&g.worker).code);
    assert(!steer_draft_host_worker_on_drained(g.worker,worker_final,&g).code);
    assert(steer_draft_named_tls_bind(g.loop,g.buffers,g.worker,lower,&p,8,2,tls_final,&g,&g.tls).code&&p&&!g.tls);
    assert(!steer_draft_named_tls_bind(g.loop,g.buffers,g.worker,lower,&p,7,2,tls_final,&g,&g.tls).code&&!p);
    uint8_t ip[]={127,0,0,1},uuid[16]={0};uuid[15]=1;
    struct steer_pv1_endpoint upstream={sizeof(upstream),STEER_PV1_DRAFT_LAYOUT,STEER_PV1_ENDPOINT_IPV4,{ip,4},(uint16_t)atoi(argv[3]),0};
    assert(!steer_draft_vless_stream_backend_create(g.loop,g.buffers,steer_draft_tls_stream_binding(g.tls),&upstream,uuid,7,3,4,16,131072,64,vless_final,&g,&g.vless).code);
    assert(!steer_draft_stream_routes_create(g.loop,7,4,4,steer_draft_vless_stream_binding(g.vless),1,select_vless,NULL,NULL,&g.routes).code);
    struct steer_pv1_flow_metadata flow={.size=sizeof(flow),.version=STEER_PV1_DRAFT_LAYOUT,.flow_class=STEER_PV1_FLOW_STREAM,.generation=7,.inbound_id=span("named"),.source=upstream,.destination=upstream};
    flow.destination.port=(uint16_t)atoi(argv[4]);
    g.flow=&flow;g.pending=steer_draft_stream_route_open(g.routes,&flow,((uint64_t)loop_now_ms()+8000)*1000000ULL,opened,&g);assert(g.pending.disposition==STEER_PV1_PENDING);
    if(!pool)assert(!steer_draft_vless_stream_backend_retire(g.vless).code&&!steer_draft_tls_stream_backend_retire(g.tls).code);
    assert(!loop_run(g.loop)&&g.workers_done&&g.native_done);
    if(pool){for(unsigned i=0;i<96;i++)ba->release(g.buffers,held[i]);}else ba->release(g.buffers,g.buf);
    assert(!steer_draft_backend_runtime_destroy(wrap).code&&!steer_draft_stream_runtime_destroy(native).code);
    assert(!steer_draft_buffers_destroy(g.buffers).code);loop_timer_free(g.work);loop_free(g.loop);
    printf("open_code=%u tx=%u rx=%u second_code=%u pool_objects=%u pool_charge=%llu drained=1\n",
        g.code,g.code?0:UP,g.code?0:DOWN,g.second_code,g.objects,(unsigned long long)g.charged);return 0;
}
