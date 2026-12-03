/* Real DOWN watcher and pool (including detached losers). Only the watcher's
 * clock is virtual; a held probe can be overtaken only by another probe. */
#define _GNU_SOURCE
#include "evline.h"
#include "hy2conn.h"
#include "pool.h"
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

void hy2_test_retry_kick(void);
void hy2_test_watch_start(const struct hy2_node *, const int *, size_t, int, int, const char *);

enum { CURRENT, BACKUP, ALL_FAIL, FLAP, SINGLE, DUP_ID, ALIAS, OOM_IDS, OOM_SEEN, OOM_POOL, NO_CUR_THREAD, EVENT, CASES };
static int mode;
enum { CUR = 2, ALT = 0 };
static const struct hy2_node nodes[] = {
    {.name = "backup", .host = "primary", .port = 444},
    {.name = "alias", .host = "PRIMARY", .port = 443},
    {.name = "current", .host = "primary", .port = 443},
};
static const int sel[] = {ALT, 1, CUR, ALT, CUR, 1};
static int ups, downs, direct, races, injected, launching, hints;
static atomic_int probes[3], backup_auth;
static sem_t started, release, drained;
static pthread_key_t loser;
static void finished(void *p) { assert(p == &drained && sem_post(&drained) == 0); }
static _Thread_local int watcher;
static time_t now, down_at;

int evline_enabled(void) { return 1; }
void evline_emit(const char *ev, ...) {
    if (!strcmp(ev, "up")) {
        assert(ups == downs); ups++;
        /* Don't advance virtual time by a whole normal watch period after this up. */
        if (mode == FLAP && ups == 2) for (int i = 0; i < 3; i++) hy2_watch_seen(-1);
    } else if (!strcmp(ev, "down")) {
        assert(ups == downs + 1 && direct == 2 * ups);
        downs++; down_at = now;
    } else {
        assert(!strcmp(ev, EVLINE_HY2_RESELECT) && mode == BACKUP && backup_auth && ups == downs);
        hints++;
    }
}

int hy2c_alive(void) { return 0; } /* No worker auth in this fixture. */
int hy2_probe_initial(const struct hy2_node *n, int s, char *why, size_t cap) {
    (void)n; (void)s; (void)why; (void)cap; abort();
}
int hy2_probe(const struct hy2_node *n, int secs, char *why, size_t cap, int *hs) {
    assert(secs == 1 || secs == 8);
    snprintf(why, cap, "no auth");
    *hs = 7; /* A finished handshake is not a successful /auth. */
    if (watcher) {
        assert(n == nodes + CUR);
        direct++;
        if (ups != downs) return -1; /* Two ordinary misses. */
        if (mode == SINGLE || mode == DUP_ID) {
            assert(now - down_at == 1 && !races);
            return 0;
        }
        assert(mode >= OOM_IDS && injected); /* No serial current timeout before the race. */
        return mode == OOM_POOL ? -1 : 0; /* Even the fallback needs its own /auth. */
    }
    int id = (int)(n - nodes);
    assert(id >= 0 && id < 3);
    int attempt = ++probes[id];
    if (mode == FLAP && id == CUR) return 0;
    if (mode == CURRENT && attempt == 1) {
        if (id == CUR) { assert(sem_wait(&started) == 0); return 0; }
        if (id == ALT) {
            assert(pthread_setspecific(loser, &drained) == 0);
            assert(sem_post(&started) == 0 && sem_wait(&release) == 0);
            return 0; /* Successful loser from the previous outage. */
        }
    }
    if (mode == CURRENT && id == CUR && attempt == 2) {
        assert(sem_post(&release) == 0 && sem_wait(&drained) == 0);
    }
    if (mode == BACKUP) {
        if (id == CUR) { assert(sem_post(&started) == 0 && sem_wait(&release) == 0); abort(); }
        if (id == ALT) { assert(sem_wait(&started) == 0); backup_auth = 1; return 0; }
    }
    return -1;
}

int hy2_probe_watch(const struct hy2_node *n, int secs, char *why, size_t cap,
                    int initial, int (*cancel)(void)) {
    (void)cancel;
    int ms;
    return initial ? hy2_probe_initial(n, secs, why, cap) : hy2_probe(n, secs, why, cap, &ms);
}

int __real_pool_race_first(const struct pool_race *, char *, size_t);
int __wrap_pool_race_first(const struct pool_race *r, char *why, size_t cap) {
    const int want[] = {CUR, ALT, 1};
    if (mode == ALIAS) {
        assert(r->n == 2 && r->ids[0] == CUR && r->ids[1] == 1 && now - down_at == 1);
    } else {
        assert(r->n == 3 && !memcmp(r->ids, want, sizeof want));
        if (!races || mode == FLAP || mode == CURRENT)
            assert(now - down_at == (mode == FLAP && downs == 2 ? 1 : 0));
    }
    assert(!r->stagger_ms && !r->max_par);
    races++;
    launching = 1;
    int w = __real_pool_race_first(r, why, cap);
    launching = 0;
    return w;
}
void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    if (watcher && mode == OOM_IDS && !launching && downs && !injected) { injected = 1; return NULL; }
    return __real_malloc(n);
}
void *__real_calloc(size_t, size_t);
void *__wrap_calloc(size_t n, size_t size) {
    if (watcher && downs && mode == (launching ? OOM_POOL : OOM_SEEN) && !injected) { injected = 1; return NULL; }
    return __real_calloc(n, size);
}
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *p) {
    if (watcher && launching && mode == NO_CUR_THREAD && !injected) { injected = 1; return EAGAIN; }
    return __real_pthread_create(t, a, fn, p);
}

int watch_clock(clockid_t clk, struct timespec *ts) {
    assert(clk == CLOCK_MONOTONIC);
    watcher = 1;
    *ts = (struct timespec){.tv_sec = now};
    return 0;
}
int watch_wait(pthread_cond_t *cv, pthread_mutex_t *mu, const struct timespec *ts) {
    (void)cv; (void)mu;
    if (mode == EVENT && ups == downs && races == 3 && !injected) {
        assert(ts->tv_sec - now == 4);
        now++;
        injected = 1;
        pthread_mutex_unlock(mu);
        hy2_test_retry_kick();
        pthread_mutex_lock(mu);
        return 0;
    }
    int delay = (int)(ts->tv_sec - now);
    now = ts->tv_sec;
    if (ups > downs) {
        if ((mode == SINGLE || mode == DUP_ID) && ups == 2) {
            assert(delay == 60 && direct == 3 && !races); _exit(0);
        }
        if (mode == FLAP && ups == 4) {
            assert(delay == 60 && direct == 6 && races == 3); _exit(0);
        }
        if (mode >= OOM_IDS && ups == 2) {
            assert(mode != OOM_POOL && delay == 60 && injected && direct == 3 && downs == 1);
            assert(races == (mode >= OOM_POOL));
            _exit(0);
        }
        assert(delay == (direct % 2 ? 3 : 60));
    } else if (mode == SINGLE || mode == DUP_ID || (mode == ALIAS && !races)) {
        assert(!races && delay == 1 && direct == 2);
    } else if (mode == FLAP) {
        assert(delay == 1 && downs == 2 && races == 1);
    } else if (mode == EVENT) {
        assert(downs == 1 && (races == 1 || races == 2 || (races == 4 && injected)));
        assert(delay == (races == 2 ? 2 : 1));
        if (races == 4) _exit(0);
    } else if (mode == ALL_FAIL) {
        static const int waits[] = {1, 2, 4, 8, 16, 30, 30, 30};
        assert(downs == 1 && direct == 2 && races > 0 && (size_t)races <= sizeof waits / sizeof *waits);
        assert(delay == waits[races-1] && probes[CUR] == races && probes[ALT] == races && probes[1] == races);
        if ((size_t)races == sizeof waits / sizeof *waits) _exit(0);
    } else if (mode == ALIAS) {
        assert(delay == 1 && downs == 1 && races == 1 && probes[CUR] == 1 && probes[1] == 1);
        _exit(0);
    } else if (mode == OOM_POOL) {
        assert(delay == 1 && injected && direct == 3 && downs == 1 && races == 1);
        _exit(0);
    } else {
        assert(mode == CURRENT && delay == 1);
        assert(downs == 2 && direct == downs * 2 && races == downs);
        assert(probes[CUR] == downs && probes[ALT] == downs && probes[1] >= 1);
        _exit(0); /* No up or supervisor exit for the failed round. */
    }
    return ETIMEDOUT;
}

/* A premature exit(0) must fail, not pass the child test. */
static void supervisor_exit(void) {
    assert(mode == BACKUP && backup_auth && hints == 1 && races == 1 && direct == 2 && ups == 1 && downs == 1);
}
int main(void) {
    const char *names[] = {"current + stale backup", "backup", "all fail through cap", "fast flap + rearm",
                           "single", "duplicate ID", "endpoint alias", "OOM ids", "OOM seen", "OOM pool", "no current thread", "network restoration wakes recovery"};
    for (mode = 0; mode < CASES; mode++) {
        pid_t pid = fork();
        assert(pid >= 0);
        if (!pid) {
            alarm(6);
            assert(atexit(supervisor_exit) == 0);
            assert(pthread_key_create(&loser, finished) == 0);
            assert(sem_init(&started, 0, 0) == 0 && sem_init(&release, 0, 0) == 0 &&
                   sem_init(&drained, 0, 0) == 0);
            static const int dup[] = {CUR, CUR}, alias[] = {CUR, 1};
            assert(setenv("STEER_SUPD", "fixture", 1) == 0);
            const int *ids = mode == ALIAS ? alias : mode == SINGLE || mode == DUP_ID ? dup : sel;
            size_t n = mode == SINGLE ? 1 : ids == sel ? sizeof sel / sizeof *sel : 2;
            hy2_test_watch_start(nodes, ids, n, CUR, 1, "hy");
            for (;;) pause();
        }
        int status;
        assert(waitpid(pid, &status, 0) == pid);
        fprintf(stderr, "hy2watchrecovery: %s: %s\n", names[mode], status ? "FAIL" : "ok");
        if (status) return 1;
    }
    return 0;
}
