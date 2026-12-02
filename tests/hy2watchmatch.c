/* Virtual clock and two nodes, no real TUN/server. Each scenario runs in a
 * child because a confirmed switch legitimately exits the helper. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "hy2.h"
#include "pool.h"
void hy2_watch_fixture(const struct hy2_node *, const int *, size_t);
void hy2_watch_path_lost_fixture(void);
static struct hy2_node nodes[2];
static const int ids[] = {0,1};
static int now, probes, races, down, scenario, in_race;
int __wrap_clock_gettime(clockid_t c, struct timespec *t) {
    assert(c == CLOCK_MONOTONIC); t->tv_sec = now; t->tv_nsec = 0; return 0;
}
int __wrap_pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *t) {
    (void)c; (void)m; assert(t->tv_sec > now && t->tv_sec <= 60); now = (int)t->tv_sec; return ETIMEDOUT;
}
int hy2_probe(const struct hy2_node *n, int secs, char *why, size_t cap, int *ms) {
    (void)ms; assert(n == nodes && secs > 0);
    if (!in_race) probes++;
    snprintf(why, cap, "test failure"); return -1;
}
int hy2_probe_initial(const struct hy2_node *n, int secs, char *why, size_t cap) {
    return hy2_probe(n, secs, why, cap, NULL);
}

int hy2_probe_watch(const struct hy2_node *n, int secs, char *why, size_t cap,
                    int initial, int (*cancel)(void)) {
    if (scenario == 4) {
        assert(!cancel());
        hy2_watch_path_lost_fixture();
        assert(cancel());
        return -1;
    }
    int ms;
    return initial ? hy2_probe_initial(n, secs, why, cap) : hy2_probe(n, secs, why, cap, &ms);
}

int hy2c_alive(void) { return (scenario == 1 || scenario == 3 || scenario == 4) && races; }
int pool_race_first(const struct pool_race *r, char *why, size_t cap) {
    (void)why; (void)cap; assert(down && r->n == 2 && r->ids[0] == 0 && r->ids[1] == 1);
    if (scenario == 4) { assert(!now && !probes); races++; return 1; }
    assert(probes == 2 && (now == 3 || (scenario == 2 && now == 18)));
    if (++races == 2) { assert(scenario == 2 && now == 18); _exit(3); }
    in_race = 1;
    assert(r->probe(r->arg, 0, why, cap) == -1);
    in_race = 0;
    return scenario >= 2 ? -1 : 1;
}
void evline_emit(const char *event, ...) {
    if (!strcmp(event,"down")) { down++; return; }
    assert(!strcmp(event,"up") && (scenario == 1 || scenario == 3) && races == 1); _exit(scenario + 1);
}
void __wrap_exit(int status) { assert(status == 0 && (scenario == 0 || scenario == 4) && races == 1); _exit(scenario + 1); }
int main(void) {
    strcpy(nodes[0].host, "current");
    strcpy(nodes[1].host, "spare");
    for (scenario = 0; scenario < 5; scenario++) {
        pid_t p = fork();
        assert(p >= 0);
        if (!p) { alarm(5); hy2_watch_fixture(nodes, ids, 2); _exit(10); }
        int status;
        assert(waitpid(p, &status, 0) == p && WIFEXITED(status) && WEXITSTATUS(status) == scenario+1);
    }
    puts("hy2watchmatch: ok"); return 0;
}
