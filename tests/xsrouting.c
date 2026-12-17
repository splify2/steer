/* Виртуальные часы TestSteeringBench. Ожидаемые решения читаем из
 * оригинального routing.json, а детектор, таймер и обе пробы — из клиента. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pkjson.h"
#include "xsmesh.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"xsrouting:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
static const uint32_t rates[]={40000,120000,240000};
struct probes { struct xp_quality path[3]; int current; unsigned calls[3]; };
static int probe(void *arg,unsigned i,struct xp_quality *q) {
    struct probes *p=arg;
    if ((int)i==p->current) return -1;
    *q=p->path[i];
    q->rate=rates[i];
    p->calls[i]++;
    return 0;
}
static int number(const struct pkj *obj,const char *key,int def) {
    const struct pkj *v=pkj_get(obj,key);
    if (!v) return def;
    if (v->t==PKJ_BOOL) return v->b;
    long n;
    CHECK(!pkj_long(v,&n));
    return (int)n;
}
static void bench(const struct pkj *test) {
    const struct pkj *segments=pkj_get(test,"segments"),*want=pkj_get(test,"want"),*rounds=pkj_get(test,"probes");
    struct xp_detector d={0};
    uint64_t chosen=0,retry=0;
    int current=0;
    unsigned segment=0,probes=0,events=0;
    printf("%s",pkj_str(pkj_get(test,"name")));
    for (int t=0;t<1800;t+=2) {
        uint64_t now=t*1000u;
        const struct pkj *s=pkj_at(segments,segment);
        while (s && t>=number(s,"until",0)) s=pkj_at(segments,++segment);
        CHECK(s);
        struct probes p={.current=current};
        for (int i=0;i<3;i++) {
            const struct pkj *v=pkj_get(s,(const char *[]){"a","b","c"}[i]);
            p.path[i]=(struct xp_quality){number(v,"Rate",0),number(v,"RTT",(int[]){30000,80000,150000}[i]),number(v,"Loss",0)};
        }
        if (number(s,"shuffle",0)) p.path[0].rtt=t%120 ? 28000+1000*(t%18) : 101000;
        int foreign=number(s,"foreign",0) && t%34<28;
        if (foreign) p.path[0].rtt=108000;
        struct xp_quality q=p.path[current];
        struct xp_report r={.cap={.cpu=500000,.limit=500000},.rtt=q.rtt,.rate=q.rate,.loss=q.loss};
        struct xp_cap remote={.cpu=500000,.limit=rates[current],.busy=foreign && !current ? 38000 : 0};
        xp_classify(&d,&r,remote,now);
        int pin=number(s,"pin",-1), next=pin;
        enum xp_reason why=XP_MANUAL;
        if (xp_due(&d,now,chosen,retry,pin>=0)) {
            long start;
            printf(" probe@%d",t);
            CHECK(!pkj_long(pkj_at(rounds,probes++),&start) && start==t);
            retry=xp_retry(now,XP_RETRY_MS);
            struct xp_quality best;
            next=xp_pick(3,probe,&p,q,number(s,"fast",0) ? 0 : q.rate,&best);
            if (next>=0) CHECK(p.calls[next]==2);
            why=d.reason;
        }
        if (next>=0 && next!=current) {
            char line[64];
            snprintf(line,sizeof line,"%d %d>%d %s",t,current,next,xp_reason(why));
            printf(" [%s]",line);
            const char *expected=pkj_str(pkj_at(want,events++));
            CHECK(expected && !strcmp(line,expected));
            chosen=now;
            current=next;
            retry=0;
            d=(struct xp_detector){0};
        }
    }
    CHECK(events==pkj_len(want) && probes==pkj_len(rounds));
    puts(" OK");
}
static int mixed(void *arg,unsigned i,struct xp_quality *q) {
    unsigned *calls=arg;
    CHECK(!i);
    *q=(*calls)++ ? (struct xp_quality){100,80000,0} : (struct xp_quality){100,60000,6};
    return 0;
}
static void boundaries(void) {
    struct xp_detector d={0};
    struct xp_cap cap={.cpu=900000,.limit=200000};
    struct xp_report r={.cap=cap,.rate=8000};
    for (int t=0;t<=30;t+=2) {
        r.rtt=t==14 ? 84000 : 32000;
        xp_classify(&d,&r,cap,t*1000);
        CHECK(r.kind!=XP_CONGESTION && !d.reason);
    }
    r.rtt=180000; r.loss=20;
    for (int t=32;t<=62;t+=2) {
        xp_classify(&d,&r,cap,t*1000);
        CHECK(d.reason==(t==62 ? XP_LOSS : XP_NONE));
    }
    CHECK(r.kind==XP_CONGESTION && r.confidence==95);
    CHECK(!xp_due(&d,62000,2001,0,0) && xp_due(&d,62000,2000,0,0));
    CHECK(!xp_due(&d,68001,0,0,0) && xp_retry(1,10)==30001);
    r.rtt=32000; r.loss=0;
    xp_classify(&d,&r,cap,64000);
    CHECK(!d.reason && r.confidence==47);
    r.rate=0;
    xp_classify(&d,&r,cap,66000);
    CHECK(!r.kind);
    /* Даже 30 с недостаточно без 12 точек. Занятый сосед сбрасывает
     * обе серии, в простое остаётся только причина delay. */
    d=(struct xp_detector){0};
    r.rtt=180000; r.loss=20; r.rate=32;
    for (unsigned i=0;i<11;i++) xp_classify(&d,&r,cap,i*3000);
    CHECK(!d.reason);
    xp_classify(&d,&r,cap,33000);
    CHECK(d.reason==XP_LOSS && !r.kind);
    struct xp_cap occupied=cap;
    occupied.busy=50000;
    xp_classify(&d,&r,occupied,35000);
    CHECK(!d.loss.count && !d.delay.count);
    r.rate=31;
    for (unsigned i=0;i<=15;i++) xp_classify(&d,&r,cap,37000+i*2000);
    CHECK(d.reason==XP_DELAY && !r.kind);
    xp_classify(&d,&r,cap,73001);
    CHECK(!d.reason && d.delay.count==1 && !d.loss.count);
    /* Для полки нужны два окна с потерями, видимый предел CPU и
     * достаточная свободная полоса. */
    d=(struct xp_detector){0};
    r.rtt=32000; r.loss=1; r.rate=8000;
    for (unsigned i=0;i<6;i++) xp_classify(&d,&r,cap,i*2000);
    CHECK(!r.kind);
    xp_classify(&d,&r,cap,12000);
    CHECK(r.kind==XP_SHELF && r.confidence==95 && r.shelf==8000 && !d.reason);
    r.rate=180000;
    xp_classify(&d,&r,cap,14000);
    CHECK(r.kind==XP_ENDPOINT && r.confidence==90 && !d.reason);
    r.rate=0;
    for (unsigned i=1;i<=3;i++) {
        xp_classify(&d,&r,cap,14000+i*2000);
        CHECK(r.confidence==(i==3 ? 0u : (90u>>i)));
    }
    struct xp_quality a={100,100000,0},b={100,80000,0};
    CHECK(xp_better(b,a,0));
    b.rtt++;
    CHECK(!xp_better(b,a,0));
    a.rtt=50000; b.rtt=35000;
    CHECK(xp_better(b,a,0));
    b.rtt++;
    CHECK(!xp_better(b,a,0));
    b=(struct xp_quality){50,1000,10};
    CHECK(!xp_better(b,a,0) && xp_cost(b,100)==43500);
    unsigned calls=0;
    CHECK(xp_pick(1,mixed,&calls,(struct xp_quality){100,100000,0},0,&a)<0 && calls==2);
    struct probes tied={.current=2,.path={{1,50000,0},{1,50000,0}}};
    CHECK(xp_pick(2,probe,&tied,(struct xp_quality){100,100000,0},0,&a)==0);
    CHECK(tied.calls[0]==2 && tied.calls[1]==2);
    struct xp_clock clock={0};
    uint32_t us;
    for (int i=0;i<9;i++) xp_stamp(&clock,i*1000);
    CHECK(!xp_rtt(&clock,1,10000,&us) && !us);
    CHECK(!xp_rtt(&clock,2,10000,&us) && us==9000);
    CHECK(xp_rtt(&clock,2,10000,&us) && xp_rtt(&clock,10,10000,&us));
    struct xp_meter m={0};
    xp_measure(&m,&r,0,0,0,(struct xp_stats){0});
    xp_measure(&m,&r,2000,500,5000,(struct xp_stats){10,1,0,0});
    CHECK(m.outgoing==2 && r.rate==20 && r.loss==100);
    m.detector=d;
    xp_measure(&m,&r,3000,400,6000,(struct xp_stats){0});
    CHECK(!m.detector.pos && !r.rate && !r.bottleneck);
    struct xp_capacity c={0};
    xp_capacity(&c,&cap,0,10,500,0);
    xp_capacity(&c,&cap,1,20,20,5999);
    CHECK(cap.busy==500 && cap.uplink==30);
    xp_capacity(&c,&cap,1,20,20,6000);
    CHECK(!cap.busy && cap.uplink==30);
    xp_capacity(&c,&cap,1,10,10,305999);
    CHECK(cap.uplink==10);
}
static uint8_t busy_first;
static int busy_key(const uint8_t key[32]) { return key[0]==busy_first; }
static void directory(void) {
    struct xs_conf c={0};
    struct xp_list l={.serial=1,.end=UINT64_MAX,.count=3};
    c.trust.chain_n=XS_CERT_SIZE;
    memcpy(c.trust.chain,"XSC2",4);
    c.trust.chain[7]=XS_TUN|XS_LINK;
    strcpy(c.transport,"tcp");
    for (unsigned i=0;i<3;i++) {
        struct xp_node *v=l.node+i;
        v->key[0]=i+1;
        v->port=443;
        v->addr.s_addr=htonl(0x0a000001+i);
        v->modes=3;
        v->load=80-40*i;
        v->rtt=30000+50000*i;
        strcpy(v->country,i==1 ? "FR" : "DE");
        snprintf(v->name,sizeof v->name,"%c.test.xst",'a'+i);
    }
    CHECK(!xp_bind(&c,l.node));
    /* Нода, занятая соседним выходом того же устройства: автомат и страна её обходят, явное имя —
     * нет; если других подходящих нет, берётся занятая. */
    xp_busy=busy_key;
    busy_first=1;
    CHECK(!xp_choose(&c,&l,"auto",0) && c.peer->pub[0]==2);
    CHECK(!xp_choose(&c,&l,"DE",0) && c.peer->pub[0]==3 && !strcmp(c.country,"DE"));
    CHECK(!xp_choose(&c,&l,"a.test.xst",0) && c.peer->pub[0]==1 && c.pinned);
    busy_first=2;
    CHECK(!xp_choose(&c,&l,"FR",0) && c.peer->pub[0]==2);
    xp_busy=NULL;
    CHECK(!xp_bind(&c,l.node));
    CHECK(!xp_choose(&c,&l,"auto",1) && c.peer->pub[0]==1);
    CHECK(!xp_choose(&c,&l,"FR",1) && !c.pinned && c.peer->pub[0]==2);
    xp_note_probe(&c,1,70000);
    CHECK(!xp_choose(&c,&l,"a.test.xst",1) && c.pinned && !*c.country);
    struct xp_path home={.addr=l.node->addr,.port=443,.key={1},.name="a.test.xst",.transport=1},p[3];
    CHECK(!xp_alternatives(&c,&l,&home,&home,0,0,p));
    CHECK(!xp_choose(&c,&l,"auto",0) && !c.pinned && c.peer->pub[0]==1);
    CHECK(!xp_choose(&c,&l,"auto",1) && c.peer->pub[0]==2);
    CHECK(!xp_choose(&c,&l,"DE",1) && c.peer->pub[0]==1);
    CHECK(xp_alternatives(&c,&l,&home,&home,0,0,p)==1 && p->key[0]==3);
    CHECK(!xp_choose(&c,&l,"auto",0));
    CHECK(xp_alternatives(&c,&l,&home,&home,0,0,p)==2 && p->key[0]==2);
    CHECK(xp_alternatives(&c,&l,&home,&home,1,0,p)==2 && p->key[0]==3);
    l.node[2].load=100;
    l.node[1].modes=2;
    CHECK(!xp_alternatives(&c,&l,&home,&home,0,0,p));
    CHECK(xp_choose(&c,&l,"b.test.xst",1));
    l.node[1].modes=3;
    CHECK(xp_alternatives(&c,&l,&home,&home,0,0,p)==1);
    l.node[1].port++;
    CHECK(xp_allowed(&c,&l,&home,p,1) && !xp_allowed(&c,&l,&home,p,0));
    c.trust.revoked_n=1;
    memcpy(c.trust.revoked[0],p->key,32);
    CHECK(!xp_allowed(&c,&l,&home,p,1));
    c.trust.revoked_n=0;
    l.end=1;
    CHECK(!xp_alternatives(&c,&l,&home,&home,0,0,p));
    l.count=0;
    CHECK(!xp_allowed(&c,&l,&home,&home,1));
    l.serial=0;
    CHECK(xp_allowed(&c,&l,&home,&home,1));
    l.count=1;
    *home.name=*l.node->name=0;
    l.node->modes=2;
    CHECK(!xp_allowed(&c,&l,&home,&home,1));
}
static void wire(void) {
    uint8_t b[200],classes[44]={1},base[XP_SIZE];
    struct xp_report r={.ip=0x01020304,.port=443,.transport=2},out;
    struct xp_route a={0x01020304,0x01020304,443,443,1,{100,1000,20}};
    struct xp_route z=a;
    z.transport=2;
    xp_encode(base,&r);
    for (int i=0;i<16;i++) {
        struct xs_channel ch={.mode=XS_PATH,.switches=1,.classes=i&1,.receive=i&8,.receive_kbps=321};
        r.last=(struct xp_switch){0x102030405060708ULL,2,i&4 ? XP_DELAY : 0,a,z};
        size_t n=xp_report_body(b,&r,&ch,classes,i&2 ? 10 : 0);
        CHECK(n==72u+(i&1 ? 44 : 0)+(i&2 ? 8 : 0)+(i&4 ? 64 : 0)+(i&8 ? 4 : 0));
        CHECK(!memcmp(b,base,XP_SIZE) && !xp_read_report(&out,b,n,&ch,2));
        CHECK(out.last.reason==r.last.reason);
        CHECK(xp_read_report(&(struct xp_report){0},b,n-1,&ch,2));
        if (!(i&4)) continue;
        uint8_t *p=b+n-(ch.receive ? 4 : 0)-64;
        static const uint8_t expected[]={
            'X','S','W','1',1,2,3,4,5,6,7,8,2,2,
            1,2,3,4,1,187,1,2,3,4,1,187,1, 0,0,0,100, 0,0,3,232, 0,0,0,20,
            1,2,3,4,1,187,1,2,3,4,1,187,2, 0,0,0,100, 0,0,3,232, 0,0,0,20
        };
        CHECK(sizeof expected==64 && !memcmp(p,expected,64));
        CHECK(out.last.unix_ms==r.last.unix_ms && out.last.to.q.loss==20);
        for (unsigned j=0;j<7;j++) {
            int k=(int[]){0,12,13,26,39,51,60}[j];
            p[k]^=255;
            CHECK(xp_read_report(&out,b,n,&ch,2));
            p[k]^=255;
        }
        memset(p+4,0,8);
        CHECK(xp_read_report(&out,b,n,&ch,2));
        memcpy(p,expected,64);
        p[26]=2;
        CHECK(xp_read_report(&out,b,n,&ch,2));
        p[26]=1;
        ch.switches=0;
        CHECK(xp_read_report(&out,b,n,&ch,2));
        CHECK(xp_report_body(b,&r,&ch,classes,i&2 ? 10 : 0)==n-64);
    }
    struct xp_history h={0};
    for (unsigned i=1;i<=35;i++) {
        r.last.unix_ms=i;
        xp_remember(&h,&r.last);
        xp_remember(&h,&r.last);
    }
    CHECK(h.count==32 && h.events[h.next].unix_ms==4);
}
int main(int argc,char **argv) {
    char err[128];
    CHECK(argc==2);
    struct pkj *tests=pkj_load(argv[1],err,sizeof err);
    CHECK(pkj_len(tests)>0);
    for (size_t i=0;i<pkj_len(tests);i++) bench(pkj_at(tests,i));
    pkj_free(tests);
    boundaries();
    directory();
    wire();
    puts("xlink: границы и 16 вариантов отчёта прошли");
    return 0;
}
