/* Проверка очередей между клиентом и потоком QUIC. Задаём часы,
 * доступное окно и размер DATAGRAM. Сокеты и библиотеки не нужны. */
#define STEER_XS_QUIC 1
#include "xsquic.c"
#include <assert.h>
#include <stdio.h>

static uint64_t clock_us=2000000;
static unsigned quota, count, wakes;
static size_t maximum;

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
    if (n>quota) n=quota;
    for (unsigned i=0;i<n;i++) order[count++]=*(uint8_t*)v[i].iov_base;
    return (int)n;
}
int main(void) {
    static struct bridge b;
    struct xs_quic_monitor m={.refs=1};
    b.monitor=&m;
    b.app_dg=-1;
    b.client=8;
    b.out[0]=(struct tx_ring){.slots=b.normal,.cap=sizeof b.normal/sizeof *b.normal};
    b.out[1]=(struct tx_ring){.slots=b.fast,.cap=sizeof b.fast/sizeof *b.fast};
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
    assert(xs_quic_pending(8,&loss)==(unsigned)normal && !loss && bytes==(uint64_t)(normal+16)*32);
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
    for (unsigned i=0;i<31;i++) outcome(&b,(us-1000000)*1000,!i);
    outcome(&b,us*1000,0);
    assert(!xs_quic_pending(8,&loss) && loss==31);
    loss=50;
    assert(!xs_quic_pending(8,&loss) && loss==50);
    clock_us+=3000999;
    loss=0;
    assert(!xs_quic_pending(8,&loss) && loss==31);
    clock_us++;
    loss=0;
    assert(!xs_quic_pending(8,&loss) && !loss);
    xs_quic_loss(mon,1);
    assert(m.refs==1 && !m.delay);
    puts("xsquicmatch, очереди DATAGRAM, квоты, частичная отправка, сроки и потери прошли");
}
