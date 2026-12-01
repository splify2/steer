/* Run the real watcher with virtual time. Never sleep, contact a node, or
 * exit the test process on failover. Each fixture starts with a fresh probe schedule. */
#include "../src/proto/hysteria2/hy2main.c"
#include <assert.h>
#include <setjmp.h>
static struct hy2_node nodes[2];
static const int ids[] = {0,1};
static int now, probes, races, down, scenario;
static jmp_buf done;
int __wrap_clock_gettime(clockid_t c, struct timespec *t) {
    assert(c == CLOCK_MONOTONIC); t->tv_sec = now; t->tv_nsec = 0; return 0;
}
int __wrap_pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *t) {
    (void)c; (void)m; assert(t->tv_sec > now && t->tv_sec <= 60); now = (int)t->tv_sec; return ETIMEDOUT;
}
int hy2_probe(const struct hy2_node *n, int secs, char *why, size_t cap, int *ms) {
    (void)ms; assert(n == nodes && secs > 0);
    if (++probes == 3) { assert(scenario == 2 && now == NW_CONFIRM_S + NW_RETRY_S); longjmp(done, 3); }
    snprintf(why, cap, "test failure"); return -1;
}
int hy2c_alive(void) { return (scenario == 1 || scenario == 3) && races; }
int pool_race_first(const struct pool_race *r, char *why, size_t cap) {
    (void)why; (void)cap; assert(down && probes == 2 && now == NW_CONFIRM_S && r->n == 1 && r->ids[0] == 1);
    races++; return scenario >= 2 ? -1 : 1;
}
void evline_emit(const char *event, ...) {
    if (!strcmp(event,"down")) { down++; return; }
    assert(!strcmp(event,"up") && (scenario == 1 || scenario == 3) && races == 1); longjmp(done, scenario + 1);
}
void __wrap_exit(int status) { assert(status == 0 && scenario == 0 && races == 1); longjmp(done, 1); }
int main(void) {
    g_nw.nodes = nodes; g_nw.sel = ids; g_nw.sel_n = 2;
    for (scenario = 0; scenario < 4; scenario++) {
        now = probes = races = down = 0;
        int result = setjmp(done);
        if (!result) nw_thread(NULL);
        assert(result == scenario + 1);
    }
    puts("hy2watchmatch: ok"); return 0;
}
