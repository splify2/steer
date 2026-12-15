/* Стоимость пары push/pop в очереди xtun. Время в мкс подаётся извне,
 * серии по 32 пакета соответствуют одному чтению из TUN в xsclient.c. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "xsqos.h"

static double seconds(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

int main(void) {
    const size_t lengths[] = {64, 1200};
    uint8_t packet[1439] = {0x45}, out[1439];
    struct xq_table *t = xq_create();
    if (!t) return 1;
    xq_lane(t,0,1);
    for (unsigned j=0;j<2;j++) {
        const int rounds = 100000;
        int wake, kind;
        size_t n = lengths[j];
        double start = seconds();
        for (int i=0;i<rounds;i++) {
            for (int k=0;k<32;k++)
                if (xq_push(t,XQ_NORMAL,k,packet,n,100,&wake)) abort();
            for (int k=0;k<32;k++)
                if (xq_pop(t,0,out,sizeof out,&kind,110)!=(int)n || out[0]!=0x45) abort();
        }
        printf("queue %zu B %.2f ns/packet\n", n, (seconds()-start)*1e9/(rounds*32));
    }
    xq_destroy(t);
    return 0;
}
