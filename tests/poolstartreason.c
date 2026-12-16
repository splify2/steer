/* Native, rootless: exercise real bootstrap and real return/evline framing. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include "pool.h"
#include "poolstart.h"

static struct pool_start_checks startup;
static _Thread_local int arm, alloc_no;
static int deny, ids[65536];
void *__real_malloc(size_t);
void *__real_calloc(size_t,size_t);
void *__wrap_malloc(size_t n) { return arm && ++alloc_no == arm ? NULL : __real_malloc(n); }
void *__wrap_calloc(size_t n,size_t z) { return arm && ++alloc_no == arm ? NULL : __real_calloc(n,z); }
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *p) {
    return deny ? EAGAIN : __real_pthread_create(t,a,fn,p);
}
static void start(void *p, int id, size_t k, size_t n) {
    (void)p; (void)id; (void)k; (void)n; startup.phase = POOL_START_LAUNCH;
}
static int probe(void *p, int id, char *why, size_t n) {
    (void)p; (void)id; pool_start_check(&startup);
    snprintf(why,n,"PRIVATE 192.0.2.77/peer\"\\\n\xff"); return -1;
}
int main(int argc, char **argv) {
    assert(argc == 2);
    int mode = atoi(argv[1]);
    struct pool_race r = {.n=mode == 3 ? 65536 : mode == 4 ? 0 : 2, .ids=ids, .probe=probe, .on_start=start};
    char raw[256], msg[POOL_START_REASON_CAP];
    if (mode == 5) { /* Formatting bound, not an actual allocation of SIZE_MAX IDs. */
        startup.phase = POOL_START_LAUNCH; startup.checked = SIZE_MAX-1; r.n = SIZE_MAX;
    } else {
        arm = mode == 1 || mode == 2 ? mode : 0; deny = mode == 3;
        assert(pool_race_first(&r,raw,sizeof raw) == -1);
        assert(!arm || alloc_no == arm); arm = 0;
    }
    evline_emit("down", "why", EVLINE_STR, pool_start_down(&startup,r.n,msg), (const char *)NULL);
    return 0;
}
