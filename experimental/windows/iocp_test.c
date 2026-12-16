/* SPDX-License-Identifier: GPL-3.0-only */
#include "iocp_stream.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

struct event {
    uint32_t count, code, size;
    struct steer_pv1_buffer *buffer;
};
static void STEER_PV1_CALL handled(void *ctx,struct steer_pv1_error e,
                                    struct steer_pv1_buffer *b,uint32_t n) {
    struct event *v=ctx;
    assert(!v->count && b==v->buffer);
    ++v->count; v->code=e.code; v->size=n;
}
static void STEER_PV1_CALL finished(void *ctx,struct steer_pv1_error e) {
    handled(ctx,e,NULL,0);
}
static void reap(struct steer_iocp *r,struct steer_pv1_async_start a,struct event *v,
                 uint32_t code,uint32_t bytes) {
    assert(a.disposition==STEER_PV1_PENDING && !v->count);
    assert(steer_iocp_dispatch(r,5000)==1);
    assert(v->count==1 && v->code==code && v->size==bytes);
    a.operation.api->cancel(a.operation.handle);
    a.operation.api->release(a.operation.handle);
}
static void sockets(SOCKET *local,SOCKET *remote) {
    SOCKET listener=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    struct sockaddr_in addr={0};
    addr.sin_family=AF_INET;
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    int len=sizeof addr;
    assert(listener!=INVALID_SOCKET && !bind(listener,(SOCKADDR *)&addr,len));
    assert(!getsockname(listener,(SOCKADDR *)&addr,&len) && !listen(listener,1));
    *local=WSASocketW(AF_INET,SOCK_STREAM,IPPROTO_TCP,NULL,0,WSA_FLAG_OVERLAPPED);
    assert(*local!=INVALID_SOCKET && !connect(*local,(SOCKADDR *)&addr,len));
    *remote=accept(listener,NULL,NULL);
    assert(*remote!=INVALID_SOCKET);
    DWORD timeout=3000;
    assert(!setsockopt(*remote,SOL_SOCKET,SO_RCVTIMEO,(char *)&timeout,sizeof timeout));
    closesocket(listener);
}
static void exercise(struct steer_iocp *r,struct steer_pv1_host *h,int mode) {
    SOCKET fd, peer;
    sockets(&fd,&peer);
    struct steer_pv1_stream_ref ref, other;
    assert(!steer_iocp_adopt(r,fd,&ref).code);
    assert(steer_iocp_adopt(r,peer,&other).code==STEER_PV1_RESOURCE_EXHAUSTED);
    assert(steer_iocp_destroy(r).code==STEER_PV1_POLICY_DENIED);
    struct steer_pv1_backend_stream *s=ref.handle;
    const struct steer_pv1_backend_stream_api *api=ref.api;
    assert(api->capabilities(s)==STEER_PV1_STREAM_CAP_HALF_CLOSE);
    assert(api->release(s).code==STEER_PV1_POLICY_DENIED);
    struct steer_pv1_buffer *b,*extra;
    struct steer_pv1_mut_span view;
    const struct steer_pv1_buffer_api *pool=steer_draft_buffers_api();
    assert(!pool->allocate(h,16,&b).code && !pool->allocate(h,16,&extra).code);
    assert(!pool->writable(h,b,&view).code);
    memcpy(view.data+2,"test",4);
    struct event ev={.buffer=b}, end={0};
    assert(api->read(s,b,15,2,handled,&ev).error.code==STEER_PV1_INVALID);
    assert(api->read(s,b,0,12,handled,&ev).error.code==STEER_PV1_RESOURCE_EXHAUSTED);
    if (!mode) {
        struct steer_pv1_async_start write=api->write(s,b,2,4,handled,&ev);
        assert(api->finish_write(s,finished,&end).error.code==STEER_PV1_POLICY_DENIED);
        assert(api->read(s,extra,0,5,handled,&ev).error.code==STEER_PV1_RESOURCE_EXHAUSTED);
        reap(r,write,&ev,0,4);
        struct steer_pv1_async_start fin=api->finish_write(s,finished,&end);
        assert(api->write(s,b,0,1,handled,&ev).error.code==STEER_PV1_POLICY_DENIED);
        reap(r,fin,&end,0,0);
        char data[4];
        for (int used=0; used<4;) {
            int got=recv(peer,data+used,4-used,0);
            assert(got>0);
            used+=got;
        }
        assert(!memcmp(data,"test",4));
        assert(recv(peer,data,1,0)==0);
        assert(send(peer,"pong",4,0)==4 && !shutdown(peer,SD_SEND));
        ev.count=0;
        reap(r,api->read(s,b,1,4,handled,&ev),&ev,0,4);
        assert(!pool->writable(h,b,&view).code && !memcmp(view.data+1,"pong",4));
        ev.count=0;
        reap(r,api->read(s,b,0,4,handled,&ev),&ev,0,0);
    } else if (mode==1) {
        struct steer_pv1_async_start fin=api->finish_write(s,finished,&end);
        assert(fin.disposition==STEER_PV1_PENDING);
        fin.operation.api->cancel(fin.operation.handle);
        reap(r,fin,&end,STEER_PV1_CANCELLED,0);
        assert(api->read(s,b,0,1,handled,&ev).error.code==STEER_PV1_POLICY_DENIED);
    } else {
        struct steer_pv1_async_start read=api->read(s,b,0,4,handled,&ev);
        assert(read.disposition==STEER_PV1_PENDING);
        assert(api->read(s,extra,0,1,handled,&ev).error.code==STEER_PV1_POLICY_DENIED);
        if (mode==2) {
            read.operation.api->cancel(read.operation.handle);
            read.operation.api->cancel(read.operation.handle);
        } else {
            api->close(s);
            assert(api->release(s).code==STEER_PV1_POLICY_DENIED);
        }
        reap(r,read,&ev,STEER_PV1_CANCELLED,0);
    }
    api->close(s); api->close(s);
    assert(!api->release(s).code);
    assert(!steer_iocp_dispatch(r,0));
    pool->release(h,b); pool->release(h,extra);
    closesocket(peer);
}
static int wait_endpoint(struct steer_iocp *r,SOCKET *fd,int listener,struct steer_pv1_stream_ref *ref) {
    for (unsigned i=0;i<500;i++) {
        int status=steer_win_ready(r,fd,listener,ref);
        if (status) return status;
        Sleep(5);
    }
    return 0;
}
static void endpoints(struct steer_pv1_host *h,int family) {
    struct steer_iocp *r=steer_iocp_create(h,2,2,16);
    struct steer_pv1_stream_ref in={0},out={0};
    uint16_t port=0;
    SOCKET listener=steer_win_listen(family,&port);
    assert(r && listener!=INVALID_SOCKET && port);
    assert(steer_win_listen(family,&port)==INVALID_SOCKET);
    assert(!steer_win_ready(r,&listener,1,&in));
    assert(!closesocket(listener));
    SOCKET failed=steer_win_dial(family,port);
    if (failed!=INVALID_SOCKET) {
        assert(wait_endpoint(r,&failed,0,&out)<0 && failed==INVALID_SOCKET);
    }
    listener=steer_win_listen(family,&port);
    assert(listener!=INVALID_SOCKET);
    for (int i=0;i<8;i++) {
        SOCKET dial=steer_win_dial(family,port);
        assert(dial!=INVALID_SOCKET);
        assert(wait_endpoint(r,&dial,0,&out)==1 && dial==INVALID_SOCKET);
        assert(wait_endpoint(r,&listener,1,&in)==1);
        const struct steer_pv1_buffer_api *pool=steer_draft_buffers_api();
        struct steer_pv1_buffer *b;
        struct steer_pv1_mut_span view;
        assert(!pool->allocate(h,8,&b).code && !pool->writable(h,b,&view).code);
        memcpy(view.data,"ping",4);
        struct event ev={.buffer=b};
        reap(r,out.api->write(out.handle,b,0,4,handled,&ev),&ev,0,4);
        ev.count=0;
        reap(r,in.api->read(in.handle,b,4,4,handled,&ev),&ev,0,4);
        assert(!pool->writable(h,b,&view).code && !memcmp(view.data+4,"ping",4));
        ev.count=0;
        reap(r,in.api->write(in.handle,b,4,4,handled,&ev),&ev,0,4);
        ev.count=0;
        memset(view.data,0,4);
        reap(r,out.api->read(out.handle,b,0,4,handled,&ev),&ev,0,4);
        assert(!pool->writable(h,b,&view).code && !memcmp(view.data,"ping",4));
        pool->release(h,b);
        in.api->close(in.handle);
        out.api->close(out.handle);
        assert(!in.api->release(in.handle).code && !out.api->release(out.handle).code);
    }
    assert(!closesocket(listener));
    assert(!steer_iocp_destroy(r).code);
    printf("PASS IOCP IPv%d endpoints: conflict, refusal, rebind, 8 accepted and dialled pairs\n",
           family==AF_INET6?6:4);
}
void service_test(struct steer_pv1_host *);
int main(void) {
    WSADATA data;
    assert(!WSAStartup(MAKEWORD(2,2),&data));
    struct steer_pv1_host *host=NULL;
    struct steer_draft_buffer_limits limits={1024,2,1};
    assert(!steer_draft_buffers_create(&limits,NULL,&host).code);
    for (int i=0;i<4;i++) {
        struct steer_iocp *runtime=steer_iocp_create(host,1,2,8);
        assert(runtime);
        for (int mode=0;mode<4;mode++) exercise(runtime,host,mode);
        assert(!steer_iocp_destroy(runtime).code);
    }
    uint16_t port=0;
    assert(steer_win_listen(AF_UNSPEC,&port)==INVALID_SOCKET && !port);
    assert(steer_win_dial(AF_UNSPEC,1234)==INVALID_SOCKET);
    endpoints(host,AF_INET);
    endpoints(host,AF_INET6);
    service_test(host);
    assert(!steer_draft_buffers_destroy(host).code && !WSACleanup());
    puts("PASS IOCP: 16 TCP streams, half-close, deferred callbacks, cancel, close, budgets and teardown");
    return 0;
}
