/* Real watch_start, detached watcher, condition signal and helper event pipe.
 * The controller releases each network answer explicitly; no wall-clock sleeps. */
#define _GNU_SOURCE
#include "hy2conn.h"
#include "pool.h"
#include "geo.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "plugkit.h"
void hy2_test_watch_start(const struct hy2_node *, const int *, size_t, int, int, const char *);
void hy2_test_ready(const struct hy2_node *, const int *, const char *);

void hy2c_refresh_addr(void) { abort(); }
void hy2_test_state(const struct hy2_node *node);
static int check_idle, writing, calls, fail_write, fail_close, check_reno;
void hy2c_status(struct hy2c_status *s) { assert(writing); memset(s,0,sizeof *s); }
const struct pk_out *pk_out(void) { assert(writing); return NULL; }
int pk_status_write(const struct pk_out *o, const char *json) {
    (void)o;
    assert(writing && json && strstr(json,"\"flows\":0"));
    if (check_idle) assert(strstr(json,"\"up\":true,\"hs_ms\":0"));
    if (check_reno) assert(strstr(json,"\"cc\":\"reno\""));
    calls++;
    return fail_write ? -1 : 0;
}
int __real_fclose(FILE *f);
int __wrap_fclose(FILE *f) {
    int rc = __real_fclose(f);
    return fail_close ? EOF : rc;
}
static int detached;
int __wrap_pthread_detach(pthread_t t) { (void)t; detached++; return 0; }

static int step[2], reply[2], events[2];
static int fail_create, attempts;
int geo_trace_exit(const char *dev, struct exit_sample *sample, char *why, size_t cap,
                   int (*prepare)(int,void *), void *ctx) {
    (void)dev; (void)sample; (void)why; (void)cap; (void)prepare; (void)ctx;
    abort();
}
static time_t now;
static struct hy2_node node = {.name = "local"};
static const int id = 0;
static const char up[] = "{\"ev\":\"up\",\"watch\":1,\"dev\":\"hy\"}\n";
static const char down[] = "{\"ev\":\"down\",\"why\":\"no auth\"}\n";

static void put(int fd, char c) { assert(write(fd, &c, 1) == 1); }
static char get(int fd) { char c; assert(read(fd, &c, 1) == 1); return c; }
static int ask(char c) { put(step[1], c); return get(reply[0]) == 'Y'; }
static void at(char c) { assert(get(step[0]) == c); }
static void answer(int yes) { put(reply[1], yes ? 'Y' : 'N'); }


int hy2c_alive(void) { return ask('A'); }
int hy2_probe_initial(const struct hy2_node *n, int secs, char *why, size_t cap) {
    assert(n == &node && secs > 0);
    snprintf(why, cap, "no auth");
    return ask('F') ? 0 : -1;
}
int hy2_probe(const struct hy2_node *n, int secs, char *why, size_t cap, int *hs) {
    assert(n == &node && secs > 0);
    *hs = 1;
    snprintf(why, cap, "no auth");
    return ask('P') ? 0 : -1;
}

int hy2_probe_watch(const struct hy2_node *n, int secs, char *why, size_t cap,
                    int initial, int (*cancel)(void)) {
    (void)cancel;
    int ms;
    return initial ? hy2_probe_initial(n, secs, why, cap) : hy2_probe(n, secs, why, cap, &ms);
}
int hy2_test_choose(struct hy2_node *, const int *, size_t);
static size_t race_count;
static int race_result;
int pool_race_first(const struct pool_race *r, char *why, size_t cap) {
    assert(race_count && r->n == race_count);
    assert(r->ids[0] == (race_count == 1 ? 1 : 2));
    snprintf(why,cap,"проверка");
    return race_result;
}

int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *tid, const pthread_attr_t *attr, void *(*run)(void *), void *arg) {
    attempts++;
    return fail_create ? EAGAIN : __real_pthread_create(tid, attr, run, arg);
}
int __wrap_clock_gettime(clockid_t clock, struct timespec *t) {
    assert(clock == CLOCK_MONOTONIC);
    *t = (struct timespec){.tv_sec = now};
    return 0;
}
int __wrap_pthread_cond_timedwait(pthread_cond_t *cv, pthread_mutex_t *mu, const struct timespec *t) {
    assert(t->tv_sec > now);
    if (node.lazy && !now) {
        now = t->tv_sec;
        return ETIMEDOUT;
    }
    if (t->tv_sec - now == 1) { /* Down: advance the recovery deadline. */
        now = t->tv_sec;
        return ETIMEDOUT;
    }
    put(step[1], t->tv_sec - now == 3 ? 'C' : 'I');
    return pthread_cond_wait(cv, mu); /* The watcher still owns mu until this wait. */
}

static void expect_events(const char *want) {
    char buf[512];
    ssize_t n = read(events[0], buf, sizeof(buf) - 1);
    if (n < 0 && errno == EAGAIN) n = 0;
    assert(n >= 0);
    buf[n] = 0;
    if (strcmp(want, buf)) {
        fprintf(stderr, "expected events <%s>, got <%s>\n", want, buf);
        exit(1);
    }
}
static void kick(void) { for (int i = 0; i < 3; i++) hy2_watch_seen(-1); }
static void miss(void) { at('A'); answer(0); at('P'); answer(0); at('A'); answer(0); }

enum scenario { COLD_PROBE, COLD_WORKER, COLD_CONFIRM, COLD_DOWN, CHECKED, LAZY, LAZY_EARLY, LAZY_GEO, NO_WATCHER };
static void run(enum scenario scenario) {
    alarm(5); /* A blocked ready or a lost signal fails the fixture. */
    assert(pipe(step) == 0 && pipe(reply) == 0 && pipe2(events, O_NONBLOCK) == 0);
    char fd[32];
    snprintf(fd, sizeof(fd), "%d", events[1]);
    assert(setenv("STEER_EVENT_FD", fd, 1) == 0);
    node.lazy = scenario == LAZY || scenario == LAZY_EARLY || scenario == LAZY_GEO;
    fail_create = scenario == NO_WATCHER || scenario == LAZY_GEO;
    if (fail_create) {
        unsetenv("STEER_NO_EXIT_TRACE");
        hy2_test_ready(&node, &id, "hy");
        /* Состояние и сторож запускаются всегда, геопроба при lazy ждёт трафика. */
        assert(attempts == (node.lazy ? 2 : 3));
        assert(!detached);
        expect_events("{\"ev\":\"up\",\"dev\":\"hy\"}\n"); /* Device only; no watch verdict. */
        hy2_watch_seen(0); kick(); expect_events("");
        return;
    }
    if (scenario == LAZY_EARLY) { now = 1; hy2_watch_seen(-1); }
    hy2_test_watch_start(&node, &id, 1, 0, scenario == CHECKED, "hy");
    if (node.lazy) {
        if (scenario == LAZY) {
            at('I'); /* Полный интервал без трафика не запускает пробу. */
            hy2_watch_seen(-1);
        }
        expect_events(up);
        miss(); at('C'); expect_events("");
        kick(); miss(); at('P'); expect_events(down);
        answer(1); at('I');
    } else if (scenario == CHECKED) {
        at('I'); /* No extra probe on startup. */
    } else {
        at('A'); answer(0);
        at('F'); expect_events(""); /* Initial path only; auth still held. */
        answer(0);
        at('A'); answer(scenario == COLD_WORKER); /* Worker authenticated during the probe? */
        if (scenario != COLD_WORKER) {
            at('C'); expect_events(""); /* One failure is not down. */
            hy2_watch_seen(0); /* Auth or flow evidence wakes a recheck, not an up. */
            at('A'); expect_events(""); answer(scenario == COLD_CONFIRM);
            if (scenario != COLD_CONFIRM) {
                at('F'); expect_events(""); answer(scenario == COLD_PROBE);
            }
            if (scenario == COLD_DOWN) {
                at('A'); answer(0);
                at('P'); expect_events(down); answer(1); /* First up is a recovery. */
            }
        }
        at('I');
    }
    expect_events(up);
    kick(); at('A'); answer(1); at('I');
    expect_events(""); /* Live QUIC: no probe, no duplicate, no restart. */
    kick(); miss(); at('C'); expect_events("");
    kick(); miss(); at('P'); expect_events(down);
    answer(1); at('I'); expect_events(up);
    kick(); at('A'); answer(1); at('I'); expect_events("");
}

void hy2_test_underlay(int silence);
static int probe_idle;
uint32_t pk_sock_mark(const struct pk_out *o) { (void)o; return 0; }
void hy2c_set_mark(uint32_t mark, int required) { (void)mark; (void)required; }
void hy2c_set_idle(int silence) { probe_idle = silence; }

int main(void) {
    writing = 1;
    fail_close = 1;
    hy2_test_state(&node);
    int partial = calls;
    fail_close = 0;
    calls = 0;
    struct hy2_node other = {.name="second"};
    fail_write = 1;
    hy2_test_state(&other);
    fail_write = 0;
    hy2_test_state(&other);
    hy2_test_state(&other);
    fprintf(stderr,"статус: после ошибки потока %d, с повтором записи %d\n",partial,calls);
    assert(!partial && calls == 2);
    check_reno = 1;
    other.reno = 1;
    strcpy(other.name, "reno");
    hy2_test_state(&other);
    assert(calls == 3);
    check_reno = 0;
    other.lazy = check_idle = 1;
    strcpy(other.name, "lazy");
    hy2_test_state(&other);
    assert(calls == 4);
    writing = 0;
    hy2_test_underlay(12);
    assert(probe_idle == 12);
    hy2_test_underlay(-1);
    assert(probe_idle == -1);
    for (enum scenario s = COLD_PROBE; s <= NO_WATCHER; s++) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (!pid) { run(s); _exit(0); }
        int status;
        assert(waitpid(pid, &status, 0) == pid);
        if (!WIFEXITED(status) || WEXITSTATUS(status)) {
            fprintf(stderr, "hy2initialreadymatch: scenario=%d status=%d\n", s, status);
            return 1;
        }
    }
    struct hy2_node nodes[3] = { {.lazy=1}, {.lazy=0}, {.lazy=1} };
    const int ids[] = {2,0,1};
    unsetenv("STEER_HY2_RESELECT");
    assert(hy2_test_choose(nodes,ids,2) == 2);
    race_count = 1;
    race_result = 1;
    assert(hy2_test_choose(nodes,ids,3) == 1);
    race_result = -1;
    assert(hy2_test_choose(nodes,ids,3) == 2);
    setenv("STEER_HY2_RESELECT","1",1);
    race_count = 3;
    assert(hy2_test_choose(nodes,ids,3) == -1);
    race_result = 0;
    assert(hy2_test_choose(nodes,ids,3) == 0);
    puts("hy2initialreadymatch: ok");
    return 0;
}
