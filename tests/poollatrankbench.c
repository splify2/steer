/* Optional real rebalancer benchmark. GNU ld wraps only the first pool lock
 * of each measured round; the total includes normal post-unlock publication. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>

static uint64_t cpu_ns(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static int phase;
static uint64_t acquired, held;
int __real_pthread_mutex_lock(pthread_mutex_t *), __real_pthread_mutex_unlock(pthread_mutex_t *);
int __wrap_pthread_mutex_lock(pthread_mutex_t *m) {
    int rc = __real_pthread_mutex_lock(m);
    if (!rc && phase == 1 && m == &g_pl.mu) { phase = 2; acquired = cpu_ns(); }
    return rc;
}
int __wrap_pthread_mutex_unlock(pthread_mutex_t *m) {
    if (phase == 2 && m == &g_pl.mu) { held = cpu_ns() - acquired; phase = 3; }
    return __real_pthread_mutex_unlock(m);
}
static void *dummy(void *x) { return x; }
static const char *name(const void *p) { (void)p; return "fixture"; }
static const struct pool_proto proto = { .ops=&f_ops, .name=name };

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int n = atoi(argv[1]), replace = !strcmp(argv[2], "replace");
    if (n < 16 || n > 8192 || (!replace && strcmp(argv[2], "full"))) return 2;
    alarm(45);
    int m = replace ? 2*n : n;
    int *ids = calloc(m, sizeof *ids);
    assert(ids);
    for (int i=0; i<m; ++i) ids[i]=i;
    pthread_t t;
    assert(!pthread_create(&t, NULL, dummy, NULL) && !pthread_join(t, NULL));
    struct pool_cfg pc = { .proto=&proto, .nodes=ids, .stride=sizeof *ids, .sel=ids,
                           .sel_n=m, .first=0, .active=n, .interval_s=3600,
                           .pick=POOL_PICK_LATENCY, .tolerance_ms=50 };
    assert(pool_setup(&pc));
    g_pl.said_up=1;
    uint64_t ns=0, lock_ns=0;
    unsigned rounds=0;
    for (int warm=1; warm || ns<5000000; warm=0) {
        for (int i=0; i<m; ++i) g_pl.lat[i]=i<n ? 100 : 10;
        for (int i=0; i<n; ++i) g_pl.slot[i]=(struct pl_slot){.node=i,.up=1,.gen=9,.due=1};
        g_pl.live_valid=0;
#ifdef PL_HEAP_MIN
        pl_heap_setup(); /* Only the scheduler index: prepare topology outside the timed round. */
#endif
        phase=1;
        uint64_t t0=cpu_ns();
        pl_lat_rebalance();
        uint64_t elapsed=cpu_ns()-t0;
        assert(phase==3 && held<=elapsed);
        phase=0;
        for (int i=0; i<n; ++i)
            assert(g_pl.slot[i].node==(replace?i+n:i) && g_pl.slot[i].gen==(unsigned)(9+replace) && g_pl.slot[i].up);
        if (!warm) { ns+=elapsed; lock_ns+=held; ++rounds; }
    }
    printf("%d,%s,%u,%.3f,%.3f\n", n, argv[2], rounds, (double)ns/rounds/1000, (double)lock_ns/rounds/1000);
    free(ids);
    return 0;
}
