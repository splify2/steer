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

static void boundaries(void) {
    struct xq_table *t=xq_create();
    CHECK(t);
    uint8_t p[1500]={0x45,[9]=1,[12]=1,[16]=2,[20]=8,[25]=53}, report[44];
    CHECK(xq_observe(t,NULL,p,27,0)==XQ_NORMAL);
    p[6]=0x20;
    CHECK(xq_observe(t,NULL,p,28,0)==XQ_NORMAL);
    p[6]=0x40; p[0]=0x46;
    CHECK(xq_observe(t,NULL,p,28,0)==XQ_NORMAL);
    p[0]=0x45; p[9]=6;
    CHECK(xq_observe(t,NULL,p,39,0)==XQ_NORMAL);
    xq_report(t,report,0);
    CHECK(!memcmp(report,(uint8_t[12]){0},12));
    p[9]=1;
    CHECK(xq_observe(t,NULL,p,28,0)==XQ_FAST);
    p[12]=2; p[16]=1; p[20]=0;
    CHECK(xq_observe(t,NULL,p,28,1)==XQ_FAST);
    p[25]++;
    CHECK(xq_observe(t,NULL,p,28,2)==XQ_FAST);
    xq_report(t,report,10001);
    CHECK(report[7]==2);
    xq_report(t,report,10002);
    CHECK(report[7]==1);

    p[9]=17; p[20]=12; p[21]=2; /* 3074 */
    for (int i=0;i<128;i++) CHECK(xq_observe(t,NULL,p,1500,11000)==XQ_FAST);
    CHECK(xq_observe(t,NULL,p,28,11000)==XQ_NORMAL); /* 192000 + 28 */
    CHECK(xq_observe(t,NULL,p,28,11999)==XQ_NORMAL);
    CHECK(xq_observe(t,NULL,p,28,12000)==XQ_FAST);

    p[9]=6; p[32]=0x50; p[33]=0x10;
    struct xs_conf c={.traffic_n=1,.traffic={{6,XQ_NORMAL,3074}}};
    CHECK(xq_observe(t,&c,p,41,13000)==XQ_NORMAL);
    CHECK(xq_observe(t,NULL,p,1100,12999)==XQ_FAST); /* правило сохранило удержание */
    CHECK(xq_observe(t,NULL,p,1100,13000)==XQ_FAST);
    CHECK(xq_observe(t,NULL,p,1100,13000)==XQ_FAST);
    CHECK(xq_observe(t,NULL,p,1100,13000)==XQ_NORMAL);
    CHECK(xq_observe(t,NULL,p,41,18000)==XQ_NORMAL);
    CHECK(xq_observe(t,NULL,p,41,23001)==XQ_FAST);
    p[33]=2;
    CHECK(xq_observe(t,NULL,p,40,23002)==XQ_FAST);
    p[33]=0x10;
    CHECK(xq_observe(t,NULL,p,297,23003)==XQ_NORMAL);
    xq_destroy(t);
}

/* Те же точки, что в Go TestShare, TestPathSelection и TestReceiveProbe. */
static void queues(struct xq_table *t) {
    uint8_t p[1]={1}, report[44];
    int wake,k,ack;
    xq_lane(t,0,1);
    for (int i=0;i<32;i++)
        for (k=0;k<3;k++) CHECK(!xq_push(t,k,0,p,1,100,&wake));
    for (int i=0;i<45;i++) {
        CHECK(xq_pop(t,0,p,1,&k,110)==1);
        CHECK((i!=8 || k==XQ_NORMAL) && (i!=44 || k==XQ_BULK));
        if (k==XQ_FAST) CHECK(!xq_push(t,k,0,p,1,110,&wake));
    }
    const int limit[]={1024,32,2048};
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
    CHECK(xq_fast(t,2,p,1,40100,0,&ack,NULL)==1);
    CHECK(xq_push(t,XQ_FAST,0,p,1,41000,&wake)==2);
    CHECK(xq_fast(t,2,p,1,81001,0,&ack,NULL)<0);
    xq_report(t,report,82);
    CHECK(!memcmp(report+36,(uint8_t[]){0,0,0,0,0,0,156,65},8));
    CHECK(xq_push(t,XQ_NORMAL,0,p,1,2041000,&wake)==2);
    CHECK(xq_push(t,XQ_BULK,0,p,1,2041000,&wake)==1);
}
static void direct(void) {
    struct xq_table *t=xq_create();
    CHECK(t);
    uint8_t big[1101]={0x45,[9]=17},game[1100]={0x45,[9]=17},out[1200];
    uint8_t ack[52]={0x45,[9]=6,[32]=0x80,[33]=0xd0}; /* опции, ECE, CWR */
    int wake,k,isa;
    xq_lane(t,0,2);
    CHECK(!xq_push(t,XQ_FAST,0,big,sizeof big,0,&wake));
    CHECK(!xq_push(t,XQ_FAST,0,ack,sizeof ack,1,&wake));
    CHECK(!xq_push(t,XQ_FAST,0,game,sizeof game,2,&wake));
    CHECK(xq_direct(t,0) && xq_fast(t,0,out,sizeof out,3,3,&isa,NULL)==1100 && !isa);
    CHECK(xq_fast(t,0,out,sizeof out,4,3,&isa,NULL)==52 && isa);
    CHECK(!xq_push(t,XQ_FAST,0,ack,sizeof ack,5,&wake));
    CHECK(!xq_fast(t,0,out,sizeof out,5,4,&isa,NULL) && !xq_direct(t,0));
    CHECK(xq_next(t,0,out,sizeof out,&k,6,-1,NULL)==1101 && k==XQ_FAST);
    CHECK(xq_next(t,0,out,sizeof out,&k,7,-1,NULL)==52 && k==XQ_ACK);
    CHECK(!xq_push(t,XQ_FAST,0,ack,sizeof ack,50004,&wake));
    CHECK(!xq_direct(t,0));
    CHECK(!xq_push(t,XQ_FAST,0,ack,sizeof ack,50005,&wake));
    CHECK(xq_fast(t,0,out,sizeof out,50005,0,&isa,NULL)==52 && isa);
    CHECK(xq_next(t,0,out,sizeof out,&k,90005,-1,NULL)<0); /* первый ACK старше 40 мс */
    ack[33]=0x12;
    CHECK(!xq_push(t,XQ_FAST,0,ack,sizeof ack,100000,&wake));
    CHECK(xq_fast(t,0,out,sizeof out,100001,4,&isa,NULL)==52 && !isa);
    CHECK(!xq_push(t,XQ_FAST,0,game,sizeof game,110000,&wake));
    xq_resume(t,0,1);
    CHECK(!xq_direct(t,0) && xq_pop(t,0,out,sizeof out,&k,260000)==1100);
    CHECK(!xq_push(t,XQ_FAST,0,game,sizeof game,300000,&wake));
    CHECK(xq_pop(t,0,out,sizeof out,&k,450001)<0);
    xq_lane(t,0,1);
    ack[33]=0x10;
    for (int i=0;i<10;i++) CHECK(!xq_push(t,XQ_FAST,0,ack,sizeof ack,0,&wake));
    CHECK(!xq_push(t,XQ_NORMAL,0,big,sizeof big,0,&wake));
    CHECK(xq_next(t,0,out,sizeof out,&k,10,-1,NULL)==52 && k==XQ_ACK);
    CHECK(!xq_push(t,XQ_FAST,0,game,sizeof game,11,&wake));
    CHECK(!xq_next(t,0,out,sizeof out,&k,11,XQ_ACK,NULL));
    CHECK(xq_next(t,0,out,sizeof out,&k,11,-1,NULL)==1100 && k==XQ_FAST);
    for (int i=0;i<6;i++) CHECK(xq_next(t,0,out,sizeof out,&k,20,XQ_ACK,NULL)==52);
    CHECK(!xq_next(t,0,out,sizeof out,&k,20,XQ_ACK,NULL));
    CHECK(xq_pop(t,0,out,sizeof out,&k,20)==1101 && k==XQ_NORMAL);
    xq_destroy(t);
}

static void aqm(void) {
    struct xq_table *t=xq_create();
    CHECK(t);
    uint8_t ip[44]={0x46,0xaa,[9]=17,[21]=12},out[64];
    int wake,k;
    for (int test=0;test<5;test++) {
        xq_lane(t,0,1);
        ip[1]=test<2 ? 0xa9+test : 0xa8;
        ip[9]=test==3 ? 6 : 17;
        uint8_t frame[53]={7,0,0,0,1,0,0,0,2};
        memcpy(frame+9,ip,sizeof ip);
        int n=test==4 ? 53 : 44;
        for (int i=0;i<14;i++) CHECK(!xq_push(t,XQ_BULK,0,test==4 ? frame : ip,n,0,&wake));
        CHECK(xq_pop(t,0,out,sizeof out,&k,7999)==n);
        CHECK(xq_pop(t,0,out,sizeof out,&k,8000)==n);
        CHECK(xq_pop(t,0,out,sizeof out,&k,107999)==n);
        int result=test==2 ? -1 : n;
        CHECK(xq_pop(t,0,out,sizeof out,&k,108000)==result);
        if (test<2) {
            CHECK(out[1]==0xab);
            unsigned sum=0;
            for (int i=0;i<24;i+=2) sum+=out[i]*256u+out[i+1];
            while (sum>>16) sum=(sum&65535)+(sum>>16);
            CHECK(sum==65535);
        } else if (test!=2) CHECK(!memcmp(out,test==4 ? frame : ip,n));
        CHECK(xq_pop(t,0,out,sizeof out,&k,207999)==n);
        CHECK(xq_pop(t,0,out,sizeof out,&k,208000)==result);
        CHECK(xq_pop(t,0,out,sizeof out,&k,278709)==n);
        CHECK(xq_pop(t,0,out,sizeof out,&k,278710)==result);
    }
    xq_lane(t,0,1);
    for (int i=0;i<5;i++) CHECK(!xq_push(t,XQ_BULK,0,ip,sizeof ip,0,&wake));
    CHECK(xq_pop(t,0,out,sizeof out,&k,8000)==44);
    CHECK(xq_pop(t,0,out,sizeof out,&k,108000)==44); /* осталось три */
    for (int i=0;i<3;i++) CHECK(!xq_push(t,XQ_BULK,0,ip,sizeof ip,108000,&wake));
    CHECK(xq_pop(t,0,out,sizeof out,&k,109000)==44);
    CHECK(xq_pop(t,0,out,sizeof out,&k,209000)<0);
    xq_destroy(t);
}

static void count_packet(void *arg,const uint8_t *p,size_t n) {
    CHECK(n==40 && p[0]==0x45);
    (*(unsigned *)arg)++;
}
static void reorder(void) {
    struct xq_table *t=xq_create();
    CHECK(t);
    unsigned count=0;
    uint8_t p[49]={7,[4]=1,[8]=3,[9]=0x45,[18]=6};
    CHECK(!xq_order(t,p,sizeof p,100,count_packet,&count));
    CHECK(xq_wait(t,100,200)==150);
    p[4]=2; p[18]=17;
    CHECK(!xq_order(t,p,sizeof p,110,count_packet,&count));
    CHECK(xq_wait(t,110,200)==40);
    xq_tick(t,150,count_packet,&count);
    CHECK(count==1 && xq_wait(t,150,200)==100);
    p[8]=2;
    CHECK(xq_order(t,p,sizeof p,200,count_packet,&count)<0);
    xq_tick(t,249,count_packet,&count);
    CHECK(count==1);
    xq_tick(t,250,count_packet,&count);
    CHECK(count==2);
    p[4]=1; p[18]=6;
    CHECK(!xq_order(t,p,sizeof p,251,count_packet,&count) && count==3);
    CHECK(xq_order(t,p,sizeof p,252,count_packet,&count)<0);
    p[8]=1;
    CHECK(!xq_order(t,p,sizeof p,253,count_packet,&count) && count==4);
    p[7]=0x10;
    CHECK(!xq_order(t,p,sizeof p,300,count_packet,&count));
    xq_tick(t,450,count_packet,&count);
    p[7]=0;
    CHECK(xq_order(t,p,sizeof p,451,count_packet,&count)<0);
    p[8]=4;
    CHECK(!xq_order(t,p,sizeof p,452,count_packet,&count));
    p[4]=3;
    for (int i=4097;i>=2;i--) {
        p[7]=i>>8; p[8]=(uint8_t)i;
        CHECK(!xq_order(t,p,sizeof p,500,count_packet,&count));
    }
    p[4]=4;
    CHECK(xq_order(t,p,sizeof p,500,count_packet,&count)==-2);
    p[4]=3; p[8]=1;
    CHECK(!xq_order(t,p,sizeof p,501,count_packet,&count) && count==4103);
    CHECK(xq_wait(t,501,200)==200);
    p[4]=4; p[8]=2;
    CHECK(!xq_order(t,p,sizeof p,510,count_packet,&count));
    p[4]=5; p[18]=17;
    CHECK(!xq_order(t,p,sizeof p,520,count_packet,&count));
    CHECK(xq_wait(t,520,200)==40);
    p[8]=1;
    CHECK(!xq_order(t,p,sizeof p,530,count_packet,&count));
    CHECK(xq_wait(t,530,200)==130);
    xq_destroy(t);
}

static uint64_t delay(struct xq_table *t,long long ms) {
    uint8_t report[44];
    xq_report(t,report,ms);
    uint64_t v=0;
    for (int i=36;i<44;i++) v=(v<<8)|report[i];
    return v;
}
static void metrics(void) {
    struct xq_table *t=xq_create();
    CHECK(t && !delay(t,0));
    xq_measure(t,XQ_WAIT,999900,999999);
    xq_measure(t,XQ_WRITE,1000000,1000010);
    xq_measure(t,XQ_STREAM,1000001,1000061);
    xq_measure(t,XQ_DEVICE,2000000,2000000);
    CHECK(delay(t,2999)==99 && delay(t,2999)==99 && delay(t,3000)==60);
    CHECK(delay(t,4000)==1 && !delay(t,5000));
    xq_measure(t,XQ_DATAGRAM,4900000,5000001);
    CHECK(delay(t,7999)==100001 && !delay(t,8000));
    xq_destroy(t);
    struct xs_loss_window w={0};
    for (int i=0;i<31;i++) xs_loss_event(&w,0,!i);
    CHECK(!w.permille);
    xs_loss_event(&w,1000,0);
    CHECK(w.permille==31 && !w.total);
    for (int i=0;i<1500;i++) xs_loss_event(&w,1999,!i);
    CHECK(w.permille==31);
    xs_loss_event(&w,2000,0);
    CHECK(w.permille==1);
    xs_loss_event(&w,5001,0);
    CHECK(!w.permille && w.total==1);
    struct xq_fec f={0};
    uint8_t ip[1092]={0x45};
    for (unsigned i=0;i<6;i++) {
        unsigned loss=((unsigned[]){0,1,19,20,49,50})[i];
        struct capture tx={0};
        unsigned group=loss>=50 ? 2 : loss>=20 ? 3 : 4;
        xq_encode(&f,ip,1091,loss,save,&tx);
        if (!loss) { CHECK(tx.count==1 && tx.n[0]==1091); continue; }
        xq_encode(&f,ip,1092,loss,save,&tx);
        CHECK(tx.n[1]==1092 && tx.n[0]==1100 && tx.data[0][6]==group);
        for (unsigned j=1;j<group;j++) xq_encode(&f,ip,1091,50,save,&tx);
        CHECK(tx.count==group+2 && tx.data[group+1][5]==group && !f.index);
    }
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
struct rows {
    uint8_t b[18][1218];
    size_t n[18];
    unsigned count, next;
};
static int capture_row(void *arg,const uint8_t *p,size_t n) {
    struct rows *r=arg;
    CHECK(r->count<18 && n<=1218);
    memcpy(r->b[r->count],p,n);
    r->n[r->count++]=n;
    return 1;
}
static int refuse_row(void *arg,const uint8_t *p,size_t n) {
    (void)arg; (void)p; (void)n;
    return 0;
}
static void check_row(void *arg,const uint8_t *p,size_t n) {
    struct rows *r=arg;
    CHECK(r->next<r->count && r->n[r->next]==n+9 && !memcmp(p,r->b[r->next]+9,n));
    r->next++;
}
static void bulk_codec(void) {
    struct xq_table *t=xq_create();
    CHECK(t);
    struct xq_fec f={0};
    uint8_t ip[1209]={0x45,0,0,20};
    struct rows r={0};
    for (unsigned i=0;i<8;i++) {
        ip[4]=i;
        CHECK(xq_bulk_send(&f.bulk,ip,20,i ? 0 : 20,capture_row,&r));
    }
    const uint8_t expected[4][29]={
        {11,0,0,0,1,0,8,0,20,0x45,0,0,20},
        {11,0,0,0,1,8,8},
        {11,0,0,0,1,9,8,0,0xa0,0x12,0,0,0xa0,0x28},
        {11,0,0,0,1,10,8,0,0x69,0x90,0,0,0x69,0x9d}
    };
    CHECK(r.count==11 && !f.bulk.index);
    for (unsigned i=0;i<4;i++) {
        unsigned idx=expected[i][5];
        CHECK(r.n[idx]==29 && !memcmp(r.b[idx],expected[i],29));
    }
    CHECK(!xq_bulk_send(&f.bulk,ip,20,3,refuse_row,NULL));
    CHECK(!f.bulk.index && xq_bulk_send(&f.bulk,ip,20,3,capture_row,&r));
    CHECK(r.b[11][4]==3 && !r.b[11][5] && r.b[11][6]==15);
    xq_reset(t,&f);
    unsigned total=0;
    for (unsigned k=8;k<=15;k+=7) {
        r.count=0;
        for (unsigned i=0;i<k;i++) {
            size_t n=1200-i*51,off=i%2 ? 0 : 9;
            memset(ip,i,sizeof ip);
            if (off) { ip[0]=7; ip[8]=i+1; }
            ip[off]=0x45;
            ip[off+2]=n>>8;
            ip[off+3]=n;
            CHECK(xq_bulk_send(&f.bulk,ip,n+off,k==8 ? 20 : 19,capture_row,&r));
        }
        CHECK(r.count==k+3 && r.n[0]==1218 && r.b[0][6]==k);
        for (unsigned lost=0;lost<(1u<<r.count);lost++) {
            if (__builtin_popcount(lost)>3) continue;
            r.next=0;
            for (unsigned i=0;i<r.count;i++) if (!(lost&(1u<<i)))
                CHECK(!xq_bulk_receive(t,&f,r.b[i],r.n[i],100,check_row,&r));
            CHECK(r.next==k);
            total+=__builtin_popcount(lost&((1u<<k)-1));
            xq_reset(t,&f);
        }
    }
    uint8_t report[44];
    xq_report(t,report,100);
    CHECK(report[18]*256u+report[19]==total && !report[27] && report[34]*256u+report[35]==total);
    r.next=0;
    CHECK(!xq_bulk_receive(t,&f,r.b[0],r.n[0],100,check_row,&r));
    CHECK(!xq_bulk_receive(t,&f,r.b[2],r.n[2],100,check_row,&r));
    CHECK(xq_bulk_wait(&f,100,200)==35 && r.next==1);
    r.next=2;
    xq_bulk_tick(t,&f,135,check_row,&r);
    CHECK(r.next==3);
    r.b[0][4]=3;
    CHECK(!xq_bulk_receive(t,&f,r.b[0],r.n[0],150,check_row,&r));
    CHECK(xq_bulk_wait(&f,150,200)==50 && r.next==3);
    r.next=0;
    xq_bulk_tick(t,&f,200,check_row,&r);
    CHECK(r.next==1 && xq_bulk_wait(&f,200,200)==200);
    xq_reset(t,&f);
    r.b[0][4]=1;
    r.next=0;
    for (unsigned i=1;i<r.count;i++)
        CHECK(!xq_bulk_receive(t,&f,r.b[i],r.n[i],300,check_row,&r));
    CHECK(!xq_bulk_receive(t,&f,r.b[0],r.n[0],301,check_row,&r) && r.next==15);
    CHECK(xq_bulk_receive(t,&f,r.b[0],r.n[0],302,check_row,&r)<0);
    xq_reset(t,&f);
    xq_report(t,report,310);
    CHECK(report[18]*256u+report[19]==total+1 && report[34]*256u+report[35]==total);
    for (unsigned i=0;i<4;i++) {
        unsigned j=((unsigned[]){5,6,7,9})[i];
        r.b[1][j]^=0xff;
        CHECK(xq_bulk_receive(t,&f,r.b[1],r.n[1],303,check_row,&r)<0);
        r.b[1][j]^=0xff;
    }
    xq_destroy(t);
}

static void adaptive(void) {
    struct xq_table *t=xq_create();
    struct xq_decision d={.flow=1};
    uint8_t ip[1200]={0x45,[9]=6},out[1200];
    int wake,k;
    xq_lane(t,0,XQ_XLD1);
    for (int kind=0;kind<=2;kind+=2) {
        d.kind=kind;
        for (int i=0;i<3;i++) {
            ip[4]=i;
            xq_update(t,0,0,i==1,0,1250);
            CHECK(!xq_admit(t,d,0,ip,sizeof ip,0,0,NULL,&wake));
        }
        CHECK(xq_used(t,0,kind)==1200);
        for (int i=0;i<3;i++) {
            CHECK(xq_pop(t,0,out,sizeof out,&k,200000)==1200 && k==kind && out[4]==i);
        }
        CHECK(!xq_used(t,0,kind));
    }
    xq_lane(t,0,XQ_LEGACY);
    CHECK(!xq_push(t,XQ_NORMAL,1,ip,sizeof ip,0,&wake) && xq_used(t,0,XQ_NORMAL)==1200);
    xq_lane(t,0,XQ_XLD1);
    CHECK(!xq_push(t,XQ_FAST,1,ip,sizeof ip,0,&wake) && xq_direct(t,0));
    xq_resume(t,0,XQ_LEGACY);
    CHECK(!xq_direct(t,0) && xq_pop(t,0,out,sizeof out,&k,0)==1200 && k==XQ_FAST);
    xq_lane(t,0,XQ_XLD1);
    CHECK(!xq_push(t,XQ_FAST,1,ip,sizeof ip,0,&wake) && xq_direct(t,0));
    xq_update(t,0,0,1,0,1231);
    CHECK(!xq_direct(t,0) && xq_pop(t,0,out,sizeof out,&k,0)==1200 && k==XQ_FAST);
    xq_update(t,0,0,1,0,1250);
    for (int i=0;i<515;i++) CHECK(!xq_push(t,XQ_NORMAL,1,ip,sizeof ip,100,&wake));
    uint64_t deadline=0;
    d.kind=XQ_NORMAL;
    CHECK(xq_admit(t,d,0,ip,sizeof ip,100,100,&deadline,&wake)==-2 && deadline==40100);
    CHECK(xq_admit(t,d,0,ip,sizeof ip,100,40100,&deadline,&wake)==-1);
    CHECK(xq_pop(t,0,out,sizeof out,&k,40100)==1200);
    CHECK(!xq_admit(t,d,0,ip,sizeof ip,100,40100,&deadline,&wake));
    xq_lane(t,0,XQ_XLD1);
    ip[9]=17;
    CHECK(!xq_push(t,XQ_NORMAL,1,ip,sizeof ip,0,&wake));
    CHECK(xq_pop(t,0,out,sizeof out,&k,100001)<0);
    CHECK(!xq_push(t,XQ_NORMAL,1,ip,sizeof ip,0,&wake));
    CHECK(!xq_push(t,XQ_NORMAL,1,ip,sizeof ip,0,&wake));
    CHECK(xq_next(t,0,out,sizeof out,&k,100000,-1,NULL)==1200);
    CHECK(xq_next(t,0,out,sizeof out,&k,100001,k,NULL)==1200);
    ip[9]=6;
    for (int i=0;i<12;i++) CHECK(!xq_push(t,XQ_NORMAL,1,ip,sizeof ip,0,&wake));
    d.kind=XQ_BULK;
    d.transition=1;
    CHECK(!xq_admit(t,d,0,ip,sizeof ip,0,0,NULL,&wake));
    for (int i=0;i<13;i++)
        CHECK(xq_pop(t,0,out,sizeof out,&k,1)==1200 && k==(i==12 ? XQ_BULK : XQ_NORMAL));
    uint8_t ack[85]={5,0,40,0x45,[3+9]=6,[3+32]=0x50,[3+33]=0x10,[44]=40};
    memcpy(ack+45,ack+3,40);
    CHECK(xq_ack_batch(ack,sizeof ack));
    ack[45+33]=0x12;
    CHECK(!xq_ack_batch(ack,sizeof ack));
    CHECK(!xq_push(t,XQ_FAST,1,ack+3,40,1,&wake));
    CHECK(!xq_direct(t,0) && xq_next(t,0,out,sizeof out,&k,1,-1,NULL)==40 && k==XQ_ACK);
    /* Как Manual bulk. После ручной замены чистый ACK уже не Fast. */
    static struct xs_conf conf;
    conf.traffic_n=1;
    conf.traffic[0]=(struct xs_traffic){6,XQ_BULK,443};
    ack[3+22]=1; ack[3+23]=187;
    d=xq_decide(t,&conf,ack+3,40,1,0);
    CHECK(d.kind==XQ_BULK && !d.seq && xq_pure_ack(ack+3,40));
    xq_update(t,0,0,1,0,1250);
    CHECK(!xq_admit(t,d,0,ack+3,40,1,1,NULL,&wake));
    CHECK(xq_used(t,0,XQ_BULK)==40 && xq_next(t,0,out,sizeof out,&k,1,-1,NULL)==40 && k==XQ_BULK);
    xq_destroy(t);
}

static void signals(void) {
    struct xs_delivery m={0};
    const uint64_t ms=1000000,base=40000000;
    xs_feedback(&m,1,0,100,30,0,base);
    xs_feedback(&m,1,ms/10,5,1,100,base);
    xs_feedback(&m,1,ms/5,5,1,100,base);
    xs_feedback(&m,1,1000*ms,100,0,100,base);
    CHECK(!m.bulk_until && m.sample.permille>=3);
    for (unsigned i=1;i<=3;i++) {
        uint64_t now=(1000+100*i)*ms;
        xs_feedback(&m,1,now,99,1,100,base);
        CHECK(m.bulk_until==(i==3 ? now+3000*ms : 0));
    }
    for (unsigned early=0;early<2;early++) {
        m=(struct xs_delivery){0};
        for (unsigned i=0;i<17;i++) xs_rtt_sample(&m,i*ms,base+i*100);
        CHECK(m.base==base+800);
        if (early) xs_rtt_sample(&m,18*ms,base/2);
        for (unsigned i=0;i<2;i++) xs_feedback(&m,1,(20+i)*ms,48,2,100,base);
        CHECK(!!m.bulk_until==early);
    }
    /* Два события перестановки ровно на границе секунды. highLoss
     * у Go видит уже обнулённую выборку, protect использует старую. */
    m=(struct xs_delivery){.base=base};
    xs_rtt_sample(&m,ms,base/2);
    xs_feedback(&m,1,ms,30,2,100,base);
    xs_feedback(&m,1,1001*ms,30,2,100,base);
    CHECK(!m.bulk_until && m.sample.permille==62 && !m.sample.events);
    for (int wide=0;wide<2;wide++) {
        m=(struct xs_delivery){0};
        xs_feedback(&m,wide,ms,10,1,0,base);
        xs_feedback(&m,wide,2*ms,10,1,0,base);
        xs_feedback(&m,wide,1001*ms,977,1,0,base);
        CHECK(m.bulk_until==(wide ? 4001*ms : 0) && m.sample.permille==3);
        xs_feedback(&m,wide,4001*ms,500,0,0,base);
        CHECK(m.bulk_until==(wide ? 4001*ms : 0));
    }
    m=(struct xs_delivery){0};
    xs_delivered(&m,ms,0,base);
    xs_delivered(&m,ms+base,1250000,base);
    CHECK(m.bdp==1250000);
    xs_delivered(&m,ms+base*2,250000,base);
    CHECK(m.bdp==1000000);
    xs_delivered(&m,2000*ms,1,base);
    CHECK(!m.bdp);
}

int main(void) {
    bulk_codec();
    adaptive();
    signals();
    boundaries();
    rates();
    direct();
    aqm();
    reorder();
    metrics();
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
    CHECK(xq_decode(t,&f,tx.data[1],38,180,save,&rx)<0 && rx.count==4);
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
