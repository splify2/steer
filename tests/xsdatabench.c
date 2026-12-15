/* Один поток, обе стороны AEAD. Никаких синтетических отказов сети.
 * В каждой группе из 1024 пакетов первые 96 приходят последними. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "xschannel.h"

enum { SIZE=1024, COUNT=1024, ROUNDS=150 };
static uint8_t input[COUNT][SIZE+32];

static double seconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec+ts.tv_nsec*1e-9;
}

static int measure(unsigned lag) {
    uint8_t key[32]={1};
    struct xs_datagrams d;
    unsigned dropped=0;
    if (xs_tun_datagrams(&d,key,key,TLS13_AEAD_AES128,UINT64_MAX)) return 1;
    double start=seconds();
    for (unsigned j=0;j<ROUNDS;j++) {
        for (unsigned i=0;i<COUNT;i++) {
            uint8_t *p=input[i];
            memset(p+16,(int)i,SIZE);
            if (xs_datagram_seal(&d,p,SIZE)) abort();
        }
        for (unsigned i=0;i<COUNT;i++) {
            unsigned k=(i+lag)%COUNT;
            if (xs_datagram_open(&d,input[k],SIZE+32)) dropped++;
            else if (input[k][16]!=(uint8_t)k || input[k][15+SIZE]!=(uint8_t)k) abort();
        }
    }
    double dt=seconds()-start;
    xs_datagrams_stop(&d);
    printf("lag=%u input=%u dropped=%u delivered=%.1f Mbit/s\n",lag,COUNT*ROUNDS,dropped,
           (COUNT*ROUNDS-dropped)*8.0*SIZE/1e6/dt);
    return dropped!=0;
}
int main(void) {
    return measure(0) || measure(96);
}
