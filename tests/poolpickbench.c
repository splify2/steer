/* Optional CPU benchmark. Build via poolpickbench.sh, which can compile this
 * exact driver against a reference checkout too. One topology per process. */
/* Like tunfloodmatch, reuse the existing tunnel fixture rather than including
 * another production .c. The runner selects the fixture from the measured tree. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main

int main(int argc, char **argv) {
    if (argc != 5) return 2;
    int n = atoi(argv[1]), stride = atoi(argv[2]), rounds = atoi(argv[4]);
    if (n < 1 || n > 65536 || stride < 0 || stride > n || rounds < 1 || rounds > 10000000) return 2;
    if (!strcmp(argv[3], "site")) g_pl.cf.by = POOL_BY_SITE;
    else if (!strcmp(argv[3], "connection")) g_pl.cf.by = POOL_BY_CONNECTION;
    else return 2;
    g_pl.n = n;
    g_pl.slot = calloc((size_t)n, sizeof *g_pl.slot);
    g_pl.live = malloc((size_t)n * sizeof *g_pl.live);
    if (!g_pl.slot || !g_pl.live) return 1;
    for (int i = 0; i < n; i++) {
        g_pl.slot[i].node = i;
        g_pl.slot[i].up = stride && i % stride == 0;
    }

    uint64_t sum = 0;
    struct flow_key key = {0};
    struct timespec start, end;
    struct { uint32_t dst; int expected; } cases[1024];
    for (unsigned i = 0; i < 1024; i++) {
        cases[i].dst = (i + 1u) * 2654435761u;
        int at = (int)(pl_mix(cases[i].dst) % (unsigned)n);
        /* First living slot at or after at, wrapping around. All down: slot 0. */
        int next = stride ? ((at + stride - 1) / stride) * stride : 0;
        cases[i].expected = next < n ? next : 0;
    }
    for (int i = -1024; i < rounds; i++) {
        unsigned j = (unsigned)i % 1024u;
        if (!i && clock_gettime(CLOCK_THREAD_CPUTIME_ID, &start)) return 1;
        key.dst = cases[j].dst;
        pthread_mutex_lock(&g_pl.mu);
        int slot = pl_pick(&key);
        pthread_mutex_unlock(&g_pl.mu);
        if ((unsigned)slot >= (unsigned)n || (stride ? slot % stride != 0 : slot != 0) ||
            (g_pl.cf.by == POOL_BY_SITE && slot != cases[j].expected)) return 1;
        sum += (unsigned)slot;
    }
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &end)) return 1;
    uint64_t ns = (uint64_t)(end.tv_sec - start.tv_sec) * 1000000000 + end.tv_nsec - start.tv_nsec;
    printf("%d\t%d\t%s\t%d\t%.2f\t%llu\n", n, stride, argv[3], rounds,
           (double)ns / rounds, (unsigned long long)sum);
    free(g_pl.live);
    free(g_pl.slot);
    return 0;
}
