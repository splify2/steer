/* Optional A/B benchmark; the runner uses the tunnel fixture of the measured checkout. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>

static unsigned long long probes;
static int healthy(const void *p, int t, char *why, size_t cap) {
    (void)p; (void)t; (void)why; (void)cap;
    ++probes;
    return 0;
}
static const struct pool_proto proto = { .ops = &f_ops, .probe = healthy };
static uint64_t cpu_ns(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
static void *dummy(void *x) { return x; }
static void kick(int i) {
    pthread_mutex_lock(&g_pl.mu);
    g_pl.slot[i].lost = 1;
    pl_kick(i);
    pthread_mutex_unlock(&g_pl.mu);
}
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int n = atoi(argv[1]);
    int head = !strcmp(argv[2], "head"), tail = !strcmp(argv[2], "tail");
    int storm = !strcmp(argv[2], "storm"), mixed = !strcmp(argv[2], "mixed");
    if (n < 2 || n > 8192 || !(head || tail || storm || mixed || !strcmp(argv[2], "due"))) return 2;
    alarm(45);
    /* Exercise normal pthread locking, rather than libc's single-thread fast path. */
    pthread_t t;
    assert(!pthread_create(&t, NULL, dummy, NULL) && !pthread_join(t, NULL));
    int *ids = calloc(n, sizeof *ids), *order = calloc(n, sizeof *order);
    int pulse = head || tail, count = pulse ? 1 : n, repeats = pulse ? 256 : 1;
    int *trace = calloc((size_t)count * repeats, sizeof *trace);
    assert(ids && order && trace);
    for (int i = 0; i < n; ++i) ids[i] = i;
    struct pool_cfg pc = { .proto=&proto, .nodes=ids, .stride=sizeof *ids, .sel=ids,
                           .sel_n=n, .first=0, .checked=1, .active=n, .interval_s=3600 };
    assert(pool_setup(&pc));
    g_pl.said_up = 1;
    if (pulse) order[0] = head ? 0 : n - 1;
    else if (mixed) {
        int w = 0;
        for (int i = 3; i < n; i += 4) order[w++] = i;
        for (int d = 0; d < 3; ++d)
            for (int i = 0; i < n; ++i)
                if (i % 4 != 3 && 2 - i % 3 == d) order[w++] = i;
        assert(w == n);
    } else memcpy(order, ids, n * sizeof *order);
    uint64_t total = 0, accepted = 0;
    for (int warm = 1; warm || total < 20000000; warm = 0) {
        uint64_t past = pl_now_ms() - 3;
        for (int i = 0; i < n; ++i) {
            int urgent = mixed && i % 4 == 3;
            g_pl.slot[i] = (struct pl_slot){ .node=i, .up=1, .kick=urgent, .lost=urgent,
                .due=pulse || storm || urgent ? past + 3600000 : past + (mixed ? 2 - i % 3 : 0) };
        }
#ifdef PL_HEAP_MIN
        pl_heap_setup(); /* Prepare synthetic inputs outside of the timed interval. */
        assert(!!g_pl.heap == (n >= PL_HEAP_MIN));
#endif
        unsigned long long before = probes;
        uint64_t start = cpu_ns();
        for (int j = 0; j < repeats; ++j) {
            if (storm) for (int i = n; i--;) kick(i);
            if (pulse) kick(order[0]);
            for (int k = 0; k < count; ++k) {
                pthread_mutex_lock(&g_pl.mu);
                int i = pl_next();
                pthread_mutex_unlock(&g_pl.mu);
                assert((unsigned)i < (unsigned)n);
                pl_check(i);
                trace[j * count + k] = i;
            }
        }
        uint64_t elapsed = cpu_ns() - start;
        assert(probes - before == (unsigned)repeats * count);
        for (int j = 0; j < repeats; ++j)
            assert(!memcmp(order, trace + j * count, count * sizeof *trace));
        if (!warm) { total += elapsed; accepted += repeats * count; }
    }
    printf("%d\t%s\t%llu\t%.2f\n", n, argv[2], (unsigned long long)accepted,
           (double)total / accepted);
    free(ids); free(order); free(trace);
    return 0;
}
