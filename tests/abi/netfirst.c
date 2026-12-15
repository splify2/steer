/* Первый вызов к net1 одновременно из нескольких рабочих. */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
#include "s2pnet.h"

static pthread_barrier_t start;
static unsigned calls;
static uint64_t counted(void) {
    __atomic_add_fetch(&calls, 1, __ATOMIC_RELAXED);
    usleep(50000);
    return s2p_net_fingerprint_calc();
}

#define s2p_net_fingerprint_calc() counted()
#include "s2pnet.c"
#undef s2p_net_fingerprint_calc

static void *read_abi(void *arg) {
    (void)arg;
    pthread_barrier_wait(&start);
    const struct s2p_net_abi *a = s2p_net_abi();
    return a->size == sizeof *a && a->fingerprint == s2p_net_fingerprint_calc() ? NULL : &calls;
}

int main(void) {
    pthread_t threads[8];
    if (pthread_barrier_init(&start, NULL, 8)) return 2;
    for (int i = 0; i < 8; i++)
        if (pthread_create(&threads[i], NULL, read_abi, NULL)) return 2;
    for (int i = 0; i < 8; i++) {
        void *err;
        if (pthread_join(threads[i], &err) || err) return 1;
    }
    pthread_barrier_destroy(&start);
    printf("%u\n", calls);
    return 0;
}
