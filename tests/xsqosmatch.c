/* Границы окна из internal/qos в Go. Часы задаёт стенд, криптографии
 * и QUIC тут нет. Проверяем байты до шифрования DATAGRAM. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xsqos.h"
#include "xsrate.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"xsqosmatch, отказ в строке %d\n",__LINE__); exit(1); } } while (0)
struct capture { uint8_t data[6][1100]; size_t n[6],count; };
static void save(void *arg,const uint8_t *p,size_t n) {
    struct capture *c=arg;
    CHECK(c->count<6 && n<=1100);
    memcpy(c->data[c->count],p,n);
    c->n[c->count++]=n;
}
/* Те же точки, что в Go TestShare, TestPathSelection и TestReceiveProbe. */
static void queues(struct xq_table *t) {
    uint8_t p[1]={1}, report[44];
    int wake,k;
    xq_lane(t,0,1);
    for (int i=0;i<32;i++)
        for (k=0;k<3;k++) CHECK(!xq_push(t,k,0,p,1,100,&wake));
    for (int i=0;i<45;i++) {
        CHECK(xq_pop(t,0,p,1,&k,110)==1);
        CHECK((i!=8 || k==XQ_NORMAL) && (i!=44 || k==XQ_BULK));
        if (k==XQ_FAST) CHECK(!xq_push(t,k,0,p,1,110,&wake));
    }
    const int limit[]={128,32,512};
    for (k=0;k<3;k++) {
        xq_lane(t,0,1);
        for (int i=0;i<limit[k];i++) {
            CHECK(xq_read_limit(t,0)==(unsigned)(limit[k]-i>32 ? 32 : limit[k]-i));
            CHECK(!xq_push(t,k,0,p,1,120,&wake) && wake==!i);
        }
        CHECK(!xq_read_limit(t,0));
        CHECK(xq_push(t,k,0,p,1,120,&wake)<0);
        CHECK(xq_lane(t,0,0)==(unsigned)limit[k] && !xq_ready(t,0));
    }
    for (int i=0;i<4;i++) xq_lane(t,i,i==2 ? 2 : 1);
    CHECK(xq_push(t,XQ_FAST,3,p,1,100,&wake)==2);
    for (unsigned i=0;i<12;i++) {
        CHECK(xq_push(t,XQ_NORMAL,i,p,1,110,&wake)==((int[]){1,0,3})[i%3]);
        CHECK(xq_push(t,XQ_BULK,3,p,1,110,&wake)==1);
    }
    CHECK(xq_fast(t,2,p,1,40100)==1);
    CHECK(xq_push(t,XQ_FAST,0,p,1,41000,&wake)==2);
    CHECK(xq_fast(t,2,p,1,81001)<0);
    xq_report(t,report,82);
    CHECK(!memcmp(report+36,(uint8_t[]){0,0,0,0,0,0,156,65},8));
    CHECK(xq_push(t,XQ_NORMAL,0,p,1,2041000,&wake)==2);
    CHECK(xq_push(t,XQ_BULK,0,p,1,2041000,&wake)==1);
}
static void rates(void) {
    uint32_t previous=0;
    CHECK(!xq_rate(&previous,255,1) && !xq_rate(&previous,256,1));
    CHECK(!xq_rate(&previous,30000,0) && !xq_rate(&previous,30000,1));
    CHECK(xq_rate(&previous,20000,1)==30000 && xq_rate(&previous,20000000,1)==10000000);
    struct xs_probe_rate p={.start=1000};
    CHECK(!xs_sample_piece(&p,1000,0,250000));
    CHECK(!xs_sample_piece(&p,2000,0,1000000));
    CHECK(xs_sample_piece(&p,3000,1,1250000)==10000);
    CHECK(!xs_sample_piece(&p,4000,1,1250000));
    struct xs_conf c={0};
    xs_record(&c,100,10000);
    xs_record(&c,101,20000);
    CHECK(xs_rate(&c,101)==17500 && !xs_rate(&c,100) && !xs_rate(&c,86501));
    c.node_kbps=500000;
    CHECK(!xs_tun_rate(&c,101));
    c.receive_kbps=12345;
    CHECK(xs_tun_rate(&c,101)==12345);
    xs_record(&c,102,4000);
    CHECK(xs_rate(&c,102)==12345 && c.cached_kbps==17500);
}
int main(void) {
    rates();
    struct xq_table *t=xq_create();
    CHECK(t);
    struct xq_fec f={0};
    struct capture tx={0},rx={0};
    uint8_t a[28]={0x45,0,0,28,[9]=17,[12]=1,[16]=2,[21]=3,[23]=4};
    uint8_t b[29]={0x45,0,0,29,[9]=17,[12]=2,[16]=1,[21]=4,[23]=3,[28]=7};
    xq_encode(&f,a,sizeof a,50,save,&tx);
    xq_encode(&f,b,sizeof b,0,save,&tx);
    CHECK(tx.count==3 && tx.n[0]==37 && tx.n[1]==38 && tx.n[2]==38);
    CHECK(!memcmp(tx.data[2],(uint8_t[]){8,0,0,0,1,2,2,0,1},9));
    CHECK(!xq_decode(t,&f,tx.data[2],38,100,save,&rx));
    CHECK(!xq_decode(t,&f,tx.data[0],37,140,save,&rx));
    CHECK(rx.count==2 && !memcmp(rx.data[0],a,28) && !memcmp(rx.data[1],b,29));
    xq_reset(t,&f);
    uint8_t report[44];
    CHECK(!xq_report(t,report,150) && report[19]==1 && !report[27] && report[35]==1);
    CHECK(!xq_decode(t,&f,tx.data[2],38,160,save,&rx));
    CHECK(!xq_decode(t,&f,tx.data[0],37,170,save,&rx));
    CHECK(!xq_decode(t,&f,tx.data[1],38,180,save,&rx) && rx.count==4);
    CHECK(xq_decode(t,&f,tx.data[1],38,181,save,&rx)<0);
    xq_reset(t,&f);
    rx.count=0;
    CHECK(!xq_decode(t,&f,tx.data[0],37,200,save,&rx));
    CHECK(!xq_decode(t,&f,tx.data[2],38,241,save,&rx) && rx.count==1);
    CHECK(xq_decode(t,&f,tx.data[2],38,242,save,&rx)<0);
    uint8_t order[37]={7,0,0,0,9,0,0,0,2};
    memcpy(order+9,a,28);
    order[36]=2;
    CHECK(!xq_order(t,order,sizeof order,300,save,&rx));
    CHECK(xq_order(t,order,sizeof order,301,save,&rx)<0 && rx.count==1);
    order[8]=order[36]=1;
    CHECK(!xq_order(t,order,sizeof order,302,save,&rx));
    CHECK(rx.count==3 && rx.data[1][27]==1 && rx.data[2][27]==2);
    order[8]=4;
    CHECK(!xq_order(t,order,sizeof order,350,save,&rx));
    order[8]=6;
    CHECK(!xq_order(t,order,sizeof order,350,save,&rx));
    CHECK(xq_wait(t,351,200)==39 && xq_wait(t,351,20)==20);
    xq_tick(t,389,save,&rx);
    CHECK(rx.count==3 && xq_wait(t,389,200)==1);
    xq_tick(t,390,save,&rx);
    CHECK(rx.count==5 && xq_wait(t,391,200)==200);
    rx.count=0;
    memset(order+5,255,4);
    CHECK(!xq_order(t,order,sizeof order,400,save,&rx));
    xq_tick(t,440,save,&rx);
    memset(order+5,0,4);
    CHECK(xq_order(t,order,sizeof order,441,save,&rx)<0);
    order[8]=1;
    CHECK(!xq_order(t,order,sizeof order,442,save,&rx) && rx.count==2);
    order[4]=10;
    CHECK(!xq_order(t,order,sizeof order,443,save,&rx) && rx.count==3);
    struct xs_conf c={.traffic_n=1,.traffic={{17,XQ_BULK,3}}};
    CHECK(xq_observe(t,&c,a,sizeof a,500)==XQ_BULK);
    CHECK(xq_observe(t,&c,b,sizeof b,501)==XQ_BULK);
    CHECK(xq_report(t,report,502)==1 && report[11]==1);
    queues(t);
    xq_destroy(t);
    puts("xsqosmatch, порядок, срок ожидания, повторы, XOR, классы, очереди, пути и оценка скорости прошли");
    return 0;
}
