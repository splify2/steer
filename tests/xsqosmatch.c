/* Границы окна из internal/qos в Go. Часы задаёт стенд, криптографии
 * и QUIC тут нет. Проверяем байты до шифрования DATAGRAM. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "xsqos.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"xsqosmatch, отказ в строке %d\n",__LINE__); exit(1); } } while (0)
struct capture { uint8_t data[6][1100]; size_t n[6],count; };
static void save(void *arg,const uint8_t *p,size_t n) {
    struct capture *c=arg;
    CHECK(c->count<6 && n<=1100);
    memcpy(c->data[c->count],p,n);
    c->n[c->count++]=n;
}
int main(void) {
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
    xq_tick(t,389,save,&rx);
    CHECK(rx.count==3);
    xq_tick(t,395,save,&rx);
    CHECK(rx.count==4);
    struct xs_conf c={.traffic_n=1,.traffic={{17,XQ_BULK,3}}};
    CHECK(xq_observe(t,&c,a,sizeof a,500)==XQ_BULK);
    CHECK(xq_observe(t,&c,b,sizeof b,501)==XQ_BULK);
    CHECK(xq_report(t,report,502)==1 && report[11]==1);
    xq_destroy(t);
    puts("xsqosmatch, порядок, срок ожидания, повторы, XOR и классы прошли");
    return 0;
}
