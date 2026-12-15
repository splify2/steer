/* Один поток, обе стороны AEAD. Никаких синтетических отказов сети.
 * В каждой группе из 1024 пакетов первые 96 приходят последними. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "xschannel.h"
#include "xsqos.h"
#include "xsroute.h"

enum { SIZE=1024, COUNT=1024, ROUNDS=150 };
static uint8_t input[COUNT][SIZE+32];

static double seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID,&ts);
    return ts.tv_sec+ts.tv_nsec*1e-9;
}

static int measure(unsigned lag) {
    uint8_t key[32]={1};
    struct xs_datagrams d;
    unsigned dropped=0;
    if (xs_tun_datagrams(&d,key,key,TLS13_AEAD_AES128,UINT64_MAX)) return 1;
    double start=seconds(),seal=0;
    for (unsigned j=0;j<ROUNDS;j++) {
        double at=seconds();
        for (unsigned i=0;i<COUNT;i++) {
            uint8_t *p=input[i];
            memset(p+16,(int)i,SIZE);
            if (xs_datagram_seal(&d,p,SIZE)) abort();
        }
        seal+=seconds()-at;
        for (unsigned i=0;i<COUNT;i++) {
            unsigned k=(i+lag)%COUNT;
            if (xs_datagram_open(&d,input[k],SIZE+32)) dropped++;
            else if (input[k][16]!=(uint8_t)k || input[k][15+SIZE]!=(uint8_t)k) abort();
        }
    }
    double dt=seconds()-start;
    xs_datagrams_stop(&d);
    double ns=1e9/(COUNT*ROUNDS);
    printf("DATAGRAM lag=%u input=%u dropped=%u delivered=%.1f Mbit/s seal=%.0f open=%.0f ns/IP\n",
           lag,COUNT*ROUNDS,dropped,(COUNT*ROUNDS-dropped)*8.0*SIZE/1e6/dt,seal*ns,(dt-seal)*ns);
    return dropped!=0;
}
/* Стоимость внутреннего шифрования и формирования записи без
 * системных вызовов передачи. Смена эпох проходит на реальных смещениях. */
enum { IP=1360, PACKETS=COUNT*ROUNDS };
static void stream(unsigned frames) {
    uint8_t root[32]={3},rec[XS_STREAM_REC_MAX],ip[IP]={0x45};
    struct tls13_keys keys={.aead=TLS13_AEAD_AES128,.key_n=16,.key={2}};
    struct xs_epoch epoch;
    if (tls13_keys_setup(&keys)) abort();
    xs_epoch_start(&epoch,root);
    uint64_t off=1;
    double start=seconds();
    for (unsigned j=0;j<PACKETS;j+=frames) {
        uint8_t *b=rec+XS_REC_HDR;
        xs_frame_put(b,1,1,0);
        size_t n=XS_CHANNEL_HDR;
        if (frames>1) b[n++]=XS_CTL_BATCH;
        for (unsigned k=0;k<frames;k++) {
            if (frames>1) { b[n++]=IP>>8; b[n++]=IP&255; }
            memcpy(b+n,ip,IP);
            n+=IP;
        }
        if (xs_rec_build(rec,n+XS_TAG) ||
            xs_epoch_seal(&epoch,&keys,off,rec,XS_REC_HDR,b,n,b+n)) abort();
        off+=XS_REC_HDR+n+XS_TAG;
    }
    printf("STREAM frames=%u IP=%u pack+seal=%.0f ns/IP\n",frames,IP,(seconds()-start)*1e9/PACKETS);
    xs_epoch_stop(&epoch);
    tls13_keys_free(&keys);
}

static void queues(void) {
    struct xq_table *t=xq_create();
    uint8_t ip[IP]={0x45,[9]=6,[15]=1,[19]=2},out[IP];
    if (!t) abort();
    xq_lane(t,0,2);
    double start=seconds();
    for (unsigned j=0;j<PACKETS;j+=32) {
        int kind,wake;
        for (int i=0;i<32;i++) {
            kind=xq_observe(t,NULL,ip,IP,10000+j/32);
            if (xq_push(t,kind,xs_flow_hash(ip,IP),ip,IP,j,&wake)) abort();
        }
        for (int i=0;i<32;i++)
            if (xq_pop(t,0,out,sizeof out,&kind,j)!=IP) abort();
    }
    printf("QoS IP=%u classify+hash+push+pop=%.0f ns/IP\n",IP,(seconds()-start)*1e9/PACKETS);
    xq_destroy(t);
}
int main(void) {
    queues();
    stream(1);
    stream(5);
    return measure(0) || measure(96);
}
