/* SPDX-License-Identifier: GPL-3.0-only */
#include "packet_flow.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

static void sleep_wake(struct steer_packet_flow *f, struct steer_mobile_packet small) {
    uint8_t bytes[1500]={0x45,0,0x05,0xdc};
    struct steer_mobile_packet full={bytes,sizeof bytes,AF_INET};
    struct steer_mobile_packet batch[STEER_MOBILE_BATCH];
    size_t count,length;
    int family;
    uint64_t read=steer_packet_read_begin(f);
    assert(read && !steer_packet_push(f,full));
    uint64_t write=steer_packet_write_begin(f,batch,&count);
    assert(write && count==1);
    uint64_t wake=steer_packet_flow_suspend(f);
    assert(wake && !steer_packet_flow_suspend(f) && !steer_packet_read_begin(f));
    assert(steer_packet_flow_start(f)==STEER_PACKET_BUSY);
    assert(steer_packet_push(f,small)==STEER_PACKET_STALE);
    assert(steer_packet_flow_resume(f,wake,1279)==STEER_PACKET_INVALID);
    assert(!steer_packet_flow_resume(f,wake,1280));
    assert(steer_packet_flow_resume(f,wake,1500)==STEER_PACKET_STALE);
    assert(!steer_packet_write_begin(f,batch,&count) && count==0);
    assert(steer_packet_push(f,full)==STEER_PACKET_INVALID);
    assert(!steer_packet_push(f,small));
    uint64_t current=steer_packet_write_begin(f,batch,&count);
    uint64_t next=steer_packet_read_begin(f);
    assert(next && current && count==1);
    assert(steer_packet_write_complete(f,write,0)==STEER_PACKET_STALE);
    assert(steer_packet_read_complete(f,read,&full,1)==STEER_PACKET_STALE);
    assert(!steer_packet_write_complete(f,current,1));
    assert(!steer_packet_read_complete(f,next,&small,1));
    wake=steer_packet_flow_suspend(f);
    assert(wake);
    steer_packet_flow_stop(f);
    assert(steer_packet_flow_resume(f,wake,1500)==STEER_PACKET_STALE);
    assert(!steer_packet_flow_start(f));
    uint64_t fresh=steer_packet_flow_suspend(f);
    assert(fresh && steer_packet_flow_resume(f,wake,1500)==STEER_PACKET_STALE);
    assert(!steer_packet_flow_resume(f,fresh,1500));
    assert(steer_packet_pop(f,bytes,sizeof bytes,&length,&family)==STEER_PACKET_BUSY);
}

int main(void) {
    uint8_t v4[20]={0x45,0,0,20},v6[41]={0x60,0,0,0,0,1},out[2048];
    struct steer_mobile_packet a={v4,sizeof v4,AF_INET}, b={v6,sizeof v6,AF_INET6};
    struct steer_mobile_packet batch[STEER_MOBILE_BATCH]={a,b};
    size_t n,len;
    int family;
    assert(steer_packet_flow_bytes()<140*1024 && !steer_packet_flow_create(9000));
    struct steer_packet_flow *f=steer_packet_flow_create(1500);
    assert(f && !steer_packet_read_begin(f) && !steer_packet_flow_start(f));
    for (int i=0;i<256;i++) {
        sleep_wake(f,b);
        uint64_t read=steer_packet_read_begin(f);
        assert(read && !steer_packet_read_begin(f));
        batch[0]=a;
        batch[1]=b;
        batch[1].family=AF_INET;
        assert(steer_packet_read_complete(f,read,batch,2)==STEER_PACKET_INVALID);
        assert(steer_packet_pop(f,out,sizeof out,&len,&family)==STEER_PACKET_BUSY);
        read=steer_packet_read_begin(f);
        assert(steer_packet_read_complete(f,read,batch,33)==STEER_PACKET_INVALID);
        batch[1]=b;
        v6[5]=2;
        read=steer_packet_read_begin(f);
        assert(steer_packet_read_complete(f,read,batch,2)==STEER_PACKET_INVALID);
        v6[5]=1;
        read=steer_packet_read_begin(f);
        struct steer_packet_bytes vectors[]={{v4,sizeof v4},{v6,sizeof v6}};
        int families[]={AF_INET,AF_INET6};
        assert(steer_packet_read_vectors(f,read,vectors,2,families,1)==STEER_PACKET_INVALID);
        assert(steer_packet_read_vectors(f,read,vectors,2,families,2)==STEER_PACKET_STALE);
        assert(steer_packet_pop(f,out,sizeof out,&len,&family)==STEER_PACKET_BUSY);
        read=steer_packet_read_begin(f);
        assert(steer_packet_read_vectors(f,read,NULL,1,families,1)==STEER_PACKET_INVALID);
        read=steer_packet_read_begin(f);
        assert(!steer_packet_read_vectors(f,read,vectors,2,families,2));
        assert(steer_packet_read_complete(f,read,batch,2)==STEER_PACKET_STALE);
        assert(!steer_packet_read_begin(f));
        v4[0]=0;
        assert(steer_packet_pop(f,out,19,&len,&family)==STEER_PACKET_INVALID);
        assert(!steer_packet_pop(f,out,sizeof out,&len,&family) && family==AF_INET && len==20 && out[0]==0x45);
        v4[0]=0x45;
        assert(!steer_packet_pop(f,out,sizeof out,&len,&family) && family==AF_INET6 && !memcmp(out,v6,41));
        for (size_t j=0;j<STEER_MOBILE_BATCH;j++) assert(!steer_packet_push(f,j%2?a:b));
        assert(steer_packet_push(f,a)==STEER_PACKET_BUSY);
        uint64_t write=steer_packet_write_begin(f,batch,&n);
        assert(write && n==32 && batch[1].family==AF_INET && batch[0].family==AF_INET6);
        assert(!steer_packet_write_complete(f,write,1));
        read=steer_packet_read_begin(f);
        assert(!steer_packet_push(f,a));
        write=steer_packet_write_begin(f,batch,&n);
        assert(steer_packet_write_complete(f,write,0)==STEER_PACKET_FAILED);
        assert(!steer_packet_flow_start(f));
        uint64_t next=steer_packet_read_begin(f);
        assert(next && next!=read);
        assert(steer_packet_read_complete(f,read,&a,1)==STEER_PACKET_STALE);
        assert(!steer_packet_read_complete(f,next,NULL,0));
        steer_packet_flow_stop(f);
        assert(!steer_packet_flow_start(f));
    }
    steer_packet_flow_destroy(f);
    printf("PASS packet flow: 256 sleep/wake cycles, MTU changes, restarts, stale callbacks, failed writes, %zu bytes\n",
           steer_packet_flow_bytes());
}
