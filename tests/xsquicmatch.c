/* Проверка очередей между клиентом и потоком QUIC. Задаём часы,
 * доступное окно и размер DATAGRAM. Сокеты и библиотеки не нужны. */
#define STEER_XS_QUIC 1
#include "xsquic.c"
#include <assert.h>
#include <stdio.h>

static uint64_t clock_us=2000000;
static unsigned quota, count, wakes;
static size_t maximum;
static int refuse;

int __wrap_clock_gettime(clockid_t id,struct timespec *t) {
    assert(id==CLOCK_MONOTONIC);
    t->tv_sec=clock_us/1000000;
    t->tv_nsec=clock_us%1000000*1000;
    return 0;
}
ssize_t __wrap_send(int fd,const void *buf,size_t n,int flags) {
    (void)buf; (void)flags;
    assert(fd==-1 && !n);
    wakes++;
    return 0;
}
size_t qc_datagram_max(const struct qc *q) {
    (void)q;
    return maximum;
}

static unsigned char order[600];
static uint64_t begin_us, finish;
static void delay_test(void *arg, uint64_t begin, uint64_t end) {
    (void)arg;
    begin_us=begin;
    finish=end;
}
int qc_datagram_sendv(struct qc *q,const struct iovec *v,size_t n) {
    (void)q;
    if (refuse) return QC_ETOOBIG;
    if (n>quota) n=quota;
    for (unsigned i=0;i<n;i++) order[count++]=*(uint8_t*)v[i].iov_base;
    return (int)n;
}
static void controller(void) {
    const uint64_t ms=1000000, base=40*ms;
    uint64_t now=ms;
    struct flight_guard g={0};
    for (int i=0;i<21;i++,now+=ms) guard_ack(&g,now,base,base,25000,2000000);
    assert(!g.limit);
    for (int i=0;i<12;i++) {
        uint64_t flight=g.limit ? g.limit : 2000000;
        int n=g.limit ? 40 : 20;
        while (n--) {
            guard_ack(&g,now,base,flight/25000*ms,25000,flight);
            now+=ms;
        }
        if (!i) assert(!g.limit);
    }
    assert(g.limit>=1000000 && g.limit<=1125000);
    uint64_t prev=g.limit;
    for (int i=0;i<80;i++,now+=ms) guard_ack(&g,now,base,base,25000,prev);
    assert(g.limit>prev);
    guard_ack(&g,now+1000*ms,base,base,25000,prev);
    assert(!g.limit);

    static struct bridge b;
    struct qc_pacing p={.large=now};
    b.wide=1;
    b.model.base=base;
    b.model.sample.permille=40;
    b.model.early_until=b.model.bulk_until=now+3000*ms;
    tune(&b,&p,now,1000,base/2,base/2,base,80000);
    assert(p.rate==96000 && p.limit==128000 && p.period==base && p.credit==1500000);
    tune(&b,&p,now+base,1000,base/2,base+10*ms,base,80000);
    assert(p.rate==84000);
    p.sent=p.rate;
    tune(&b,&p,now+2*base,1000,base/2,base,base,80000);
    assert(p.rate==88000);
    b.measured=181;
    tune(&b,&p,now+3*base,1000,base/2,base,base,80000);
    assert(!b.window.size && p.credit==ms);
    b.ack_run=16;
    tune(&b,&p,now+4*base,1000,base/2,base,base,80000);
    assert(p.rate==144000);
    tune(&b,&p,now+3000*ms,1000,base/2,base,base,80000);
    assert(!p.limit && !b.guard.tight && p.credit==2500000);
}

int main(void) {
    controller();
    static struct bridge b;
    struct xs_quic_monitor m={.refs=1};
    b.monitor=&m;
    b.app_dg=b.dg=-1;
    b.client=8;
    b.out[0]=(struct tx_ring){.slots=b.normal,.cap=sizeof b.normal/sizeof *b.normal};
    b.out[1]=(struct tx_ring){.slots=b.fast,.cap=sizeof b.fast/sizeof *b.fast};
    b.out[2]=(struct tx_ring){.slots=b.acks,.cap=4};
    head=&b;
    struct xs_quic_monitor *mon=xs_quic_track(8,delay_test,NULL);
    assert(mon==&m && !xs_quic_datagrams(8));
    maximum=1132;
    ready(&b);
    assert(xs_quic_datagrams(8));
    uint64_t us=now_us(), bytes=0, expiry=UINT64_MAX;
    uint8_t data[64]={0};
    struct xs_quic_dg packet={data,sizeof data,0,us};
    const int normal=(int)(sizeof b.normal/sizeof *b.normal);
    for (int i=0;i<normal+2;i++) assert(xs_quic_send(8,-1,&packet,1,&bytes)==(i>=normal));
    data[0]=1; packet.fast=1;
    for (int i=0;i<18;i++) assert(xs_quic_send(8,-1,&packet,1,&bytes)==(i>=16));
    assert(wakes==2);
    uint32_t loss=0;
    assert(!xs_quic_pending(8,&loss) && xs_quic_state(8,0,0).room==0 && !loss && bytes==(uint64_t)(normal+16)*32);
    assert(!send_queued(&b,&expiry) && expiry==us+40001);
    clock_us+=40000;
    quota=6;
    assert(send_queued(&b,&expiry) && count==6);
    quota=16;
    while (send_queued(&b,&expiry)) {}
    assert(count==(unsigned)normal+16 && finish==clock_us && begin_us==us);
    for (unsigned i=0;i<count;i++) assert(order[i]==(i<8 || (i>=9 && i<17)));
    us=clock_us;
    packet.at=us-40001;
    assert(!xs_quic_send(8,-1,&packet,1,&bytes));
    packet.fast=0;
    packet.at=us-100001;
    assert(!xs_quic_send(8,-1,&packet,1,&bytes));
    assert(!send_queued(&b,&expiry) && b.loss.queue==2 && count==(unsigned)normal+16 && begin_us==us-100001);
    xs_quic_tun(8,1);
    struct qc_pacing pace={0};
    for (unsigned i=0;i<31;i++) outcome(&b,(us-1000000)*1000,!i);
    feedback(&b,(us-1000000)*1000,10000,40000000,40000000,0,0,&pace);
    outcome(&b,us*1000,0);
    feedback(&b,us*1000,1000,40000000,40000000,0,0,&pace);
    assert(!xs_quic_pending(8,&loss) && loss==31);
    loss=50;
    assert(!xs_quic_pending(8,&loss) && loss==50);
    clock_us+=3000001;
    outcome(&b,clock_us*1000,0);
    feedback(&b,clock_us*1000,1000,40000000,40000000,0,0,&pace);
    loss=0;
    assert(!xs_quic_pending(8,&loss) && !loss);
    /* PMTU уменьшается между постановкой и принятием ngtcp2. */
    uint8_t sealed[1241]={0},ip[1200]={0x45},out[1200];
    assert(!xs_quic_write(8,-1,sealed,sizeof sealed,us,ip,sizeof ip));
    maximum=1250;
    ready(&b);
    bytes=0;
    for (int i=0;i<3;i++) {
        ip[4]=i;
        assert(xs_quic_write(8,-1,sealed,sizeof sealed,us,ip,i==2 ? 0 : sizeof ip));
        bytes+=1209;
    }
    quota=1;
    assert(send_queued(&b,&expiry));
    refuse=1;
    assert(send_queued(&b,&expiry) && xs_quic_state(8,0,0).failed);
    uint64_t at;
    assert(xs_quic_fallback(8,out,&at,&bytes)==1200 && out[4]==1 && at==us);
    assert(!xs_quic_fallback(8,out,&at,&bytes) && bytes==1209 && !xs_quic_state(8,0,0).failed);
    xs_quic_loss(mon,1);
    assert(m.refs==1 && !m.delay);
    puts("xsquicmatch, очереди DATAGRAM, квоты, частичная отправка, сроки и потери прошли");
}
