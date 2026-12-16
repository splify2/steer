/* Use the selected tree's existing stack/pool fixture; only the inner
 * transport is replaced for the differential check and CPU benchmark. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>
#include <limits.h>
#include <stddef.h>

#define CAP 65536
static struct pl_slot slots[CAP];
static int live_ids[CAP], nodes[CAP];
struct session { union { struct pl_sess s; unsigned char hdr[PL_HDR]; }; int inner; };
_Static_assert(offsetof(struct session, inner) == PL_HDR, "inner session alignment");
static const void *seen_node;
static void *seen_inner;
static int seen_timeout, calls, transport_rc;
static int record(const void *p, void *sess, int timeout) {
    calls++; seen_node = p; seen_inner = sess; seen_timeout = timeout; return transport_rc;
}
static int sink(const void *p, void *sess, int timeout) {
    *(int *)sess = *(const int *)p + timeout; return 0;
}
static const struct dialer_ops recording = { .connect = record }, timed = { .connect = sink };
static void setup(int n) {
    g_pl.n = n; g_pl.slot = slots; g_pl.live = live_ids; g_pl.live_valid = 0;
    g_pl.cf.nodes = nodes; g_pl.cf.stride = sizeof *nodes; g_pl.rr = 0; g_pl.deaths = 7;
    for (int i = 0; i < n; ++i) { slots[i].gen = (unsigned)i + 3; nodes[i] = i; }
}
static void assign(int i, int state) { /* up, assigned/down, or empty (even if up) */
    pl_slot_set(slots+i, state ? g_pl.n-1-i : -1, state != 1);
}
static int legacy(unsigned rr) {
    for (int d = 0; d < g_pl.n; ++d) {
        int i = (int)((rr + (unsigned)d) % (unsigned)g_pl.n);
        if (slots[i].node >= 0 && slots[i].up) return i;
    }
    return -1;
}
static unsigned count;
static void compare(unsigned rr) {
    struct session a; memset(&a, 0x5a, sizeof a);
    a.s.node = NULL; a.s.slot = a.s.nidx = -1;
    struct session before; memcpy(&before, &a, sizeof a);
    g_pl.rr = rr; int pick = legacy(rr), timeout = (int)(++count % 71);
    calls = 0; transport_rc = count & 1 ? 0 : -73;
    int rc = pl_connect(&g_pl, &a.s, timeout);
    if (pick < 0) {
        assert(rc == TR_ECONNECT && !calls && g_pl.rr == rr && !memcmp(&before, &a, sizeof a));
        return;
    }
    assert(rc == transport_rc && calls == 1 && g_pl.rr == (unsigned)pick+1);
    assert(a.s.slot == pick && a.s.gen == slots[pick].gen && a.s.ep == g_pl.deaths);
    assert(a.s.nidx == slots[pick].node && a.s.node == nodes+a.s.nidx && seen_node == a.s.node);
    assert(seen_inner == &a.inner && seen_timeout == timeout);
    assert(!memcmp(&before.s.k, &a.s.k, sizeof a.s.k) && a.s.udp == before.s.udp && a.s.opened == before.s.opened);
    /* Already bound: pass through, no new round-robin turn. */
    calls = 0;
    assert(pl_connect(&g_pl, &a.s, timeout+1) == transport_rc && calls == 1 && g_pl.rr == (unsigned)pick+1);
    assert(seen_node == nodes+slots[pick].node && seen_inner == &a.inner && seen_timeout == timeout+1);
}
static uint32_t seed = 0x6ab192d7;
static uint32_t draw(void) { seed ^= seed<<13; seed ^= seed>>17; seed ^= seed<<5; return seed; }
static void discard(void *sess) { (void)sess; }
static void reuse(void) {
    static const struct dialer_ops ops = { .connect = record, .close = discard };
    g_pl.in = &ops;
    for (int failed = 0; failed <= 1; failed++) {
        struct session a = {0};
        setup(2);
        assign(0, 2); assign(1, 2);
        transport_rc = failed ? -73 : 0;
        assert(pl_connect(&g_pl, &a.s, 1) == transport_rc && seen_node == nodes + 1);
        if (!failed) pl_close(&a.s);
        /* Стек использует тот же буфер запасной без flow_open и clear. */
        assign(0, 1);
        transport_rc = 0;
        assert(!pl_connect(&g_pl, &a.s, 1) && seen_node == nodes && a.s.slot == 1);
    }
}
static void functional(void) {
    reuse();
    g_pl.in = &recording;
    setup(0); compare(0); compare(UINT_MAX); /* Empty fixture, no modulo or transport call. */
    for (int n = 1; n <= 7; ++n) {
        setup(n);
        for (unsigned mask = 0; mask < (1u<<n); ++mask) {
            for (int i = 0; i < n; ++i) assign(i, (mask & (1u<<i)) ? 0 : 2);
            pl_index_live(); /* deliberately stale opposite set after mutation */
            for (int i = 0; i < n; ++i) assign(i, (mask & (1u<<i)) ? 2 : i%2);
            for (int valid = 0; valid <= 1; ++valid) {
                if (valid) pl_index_live();
                for (unsigned rr = 0; rr <= (unsigned)n+1; ++rr) compare(rr);
                for (unsigned k = 0; k <= (unsigned)n; ++k) compare(UINT_MAX-k);
            }
        }
    }
    /* With unsigned wrap, the legacy sequence can omit a live slot entirely:
     * UINT_MAX%97, then 0..95. A plain lower_bound with cyclic wrap is wrong. */
    setup(97);
    for (int i = 0; i < 97; ++i) assign(i, i == 96 ? 2 : 1);
    pl_index_live();
    assert(legacy(UINT_MAX) == -1);
    compare(UINT_MAX); compare(97);
    assign(96, 0); assign(24, 2); compare(25);
    const int sizes[] = {16, 97, 1024, 65535, 65536};
    for (size_t s = 0; s < sizeof sizes/sizeof *sizes; ++s) {
        int n = sizes[s]; setup(n);
        for (int i = 0; i < n; ++i) assign(i, i%2);
        for (int step = 0; step < 300; ++step) {
            if (!(step%3)) pl_index_live();
            else {
                int i = (int)(draw()%(unsigned)n);
                assign(i, (int)(draw()%3));
            }
            compare(g_pl.rr); compare((unsigned)n); compare(draw()); compare(UINT_MAX-draw()%(unsigned)n);
        }
    }
    /* A first or nearby hit after invalidation mustn't pay for a 65k rebuild. */
    setup(CAP);
    for (int i = 0; i < CAP; ++i) assign(i, 2);
    pl_index_live();
    assign(0, 1); compare(0); assert(!g_pl.live_valid);
    assign(0, 2); compare(0); assert(!g_pl.live_valid);
    printf("PASS %u differential calls (plus bound pass-throughs)\n", count);
}

/* The timer includes both pl_connect locks, pl_bind, inner connect and pl_seen.
 * Churn includes a real slot mutation; eager additionally measures rebuilding
 * the index under that mutation lock before every pick. No timed I/O. */
static uint64_t ns(void) {
    struct timespec t; assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t));
    return (uint64_t)t.tv_sec*1000000000 + t.tv_nsec;
}
static void bench(int n, int stride, int churn, int rounds) {
    assert(n > 0 && n <= CAP && stride >= 0 && rounds > 0);
    setup(n); g_pl.in = &timed;
    for (int i = 0; i < n; ++i) assign(i, stride && !(i%stride) ? 2 : 1);
    pl_index_live(); struct session a = {0}; uint64_t t0 = 0, sum = 0;
    for (int k = -32; k < rounds; ++k) {
        if (!k) { sum = 0; t0 = ns(); }
        if (churn) {
            pthread_mutex_lock(&g_pl.mu);
            assign(n/2, (k & 1) ? 1 : 2);
            if (churn == 2) pl_index_live();
            pthread_mutex_unlock(&g_pl.mu);
        }
        a.s.node = NULL;
        int rc = pl_connect(&g_pl, &a.s, 13);
        sum += rc ? 1u : (unsigned)a.inner + 1u;
    }
    printf("%d %d %d %d %.3f %llu\n", n, stride, churn, rounds, (double)(ns()-t0)/rounds,
           (unsigned long long)sum);
}
int main(int argc, char **argv) {
    assert(!pthread_cond_init(&g_pl.cv, NULL));
    if (argc == 1) functional();
    else { assert(argc == 5); bench(atoi(argv[1]), atoi(argv[2]), atoi(argv[3]), atoi(argv[4])); }
    assert(!pthread_cond_destroy(&g_pl.cv)); return 0;
}
