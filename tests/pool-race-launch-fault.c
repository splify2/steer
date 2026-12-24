/* Native netns gate only. Preloaded by the *target helper's* private manifest.
 * Arm only the coordinator's hand-off between on_start and its detached create;
 * neither a worker callback nor a later TUN/watch create consumes a fault. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "pool.h"

static _Thread_local size_t arm;
static void (*announce)(void *, int, size_t, size_t);
static int (*probe)(void *, int, char *, size_t);
static int refuse, poison;
static void *next(const char *sym) {
    void *p = dlsym(RTLD_NEXT, sym);
    if (!p) { fprintf(stderr, "race gate: missing %s\n", sym); _exit(92); }
    return p;
}
static void start(void *arg, int id, size_t k, size_t n) {
    arm = 0;
    announce(arg, id, k, n);
    arm = k;
}
static int real_probe(void *arg, int id, char *why, size_t cap) {
    arm = 0; /* also disarm if malloc(job) failed and we got an inline probe */
    int rc = probe(arg, id, why, cap);
    dprintf(2, "RACE-PROBE %ld %d %d\n", (long)getpid(), id, rc == 0);
    if (rc && poison) {
        /* Hostile diagnostic only; never change a real network result. */
        snprintf(why, cap, "PRIVATE 192.0.2.77/peer \"\\\n\xff: %0250d", 1);
        dprintf(2, "RACE-POISON %ld %d 1\n", (long)getpid(), id);
    }
    return rc;
}
int s2p_pool_race_first(const struct pool_race *r, char *why, size_t cap) {
    int (*race)(const struct pool_race *, char *, size_t) = next("s2p_pool_race_first");
    const char *mode = getenv("POOL_RACE_TEST");
    if (!mode || probe) return race(r, why, cap); /* only the first startup race */
    FILE *target;
    for (int i = 0; !(target = fopen("/run/gate/race-go", "r")); i++) {
        if (i == 800 || errno != ENOENT) _exit(93); /* PID and pipe first */
        usleep(10000);
    }
    long wanted;
    if (fscanf(target, "%ld", &wanted) != 1) _exit(93);
    fclose(target);
    if (wanted != (long)getpid()) return race(r, why, cap); /* supervisor replacement */
    struct pool_race copy = *r;
    announce = r->on_start; probe = r->probe;
    refuse = strcmp(mode, "ordinary") != 0;
    poison = !refuse || !strcmp(mode, "deny");
    copy.on_start = start; copy.probe = real_probe;
    int w = race(&copy, why, cap);
    arm = 0;
    if (w < 0 && (!strcmp(mode, "limit") || poison)) {
        /* Sample Xray/origin before this PID can exit and be replaced. Do not
         * pause or fault any supervisor replacement, or change the race result. */
        dprintf(2, "RACE-DONE %ld 0 0\n", (long)getpid());
        for (int i = 0; access("/run/gate/verdict-read", F_OK); i++) {
            if (i == 800 || errno != ENOENT) _exit(95);
            usleep(10000);
        }
    }
    return w;
}
int pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg) {
    if (arm) {
        size_t k = arm; arm = 0;
        int detach;
        if (!a || pthread_attr_getdetachstate(a, &detach) || detach != PTHREAD_CREATE_DETACHED) _exit(94);
        dprintf(2, "RACE-JOB %ld %zu %d\n", (long)getpid(), k, refuse);
        if (refuse) return EAGAIN;
    }
    int (*real)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *) = next("pthread_create");
    return real(t,a,fn,arg);
}
