/* Exercise the real race including its private claim/lifetime path. No network. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>
#include <semaphore.h>
#include <stdatomic.h>

enum { THREAD, JOB, LIMIT, RESUME, CLAIM, MIXED, LATE, NORMAL, PREFIX, FANOUT, CTX_OOM, IDS_OOM };
static int which, launches, faults, starts, claims, open_claim = 1;
static int ids[65536];
static _Thread_local int armed;
static atomic_int probes, inline_n, fails, active, peak, workers;
static sem_t blocked, release_loser, refused, drained;
static pthread_key_t key;
static void departed(void *p) { assert(p == &drained && !sem_post(&drained)); }

void *__real_malloc(size_t);
void *__wrap_malloc(size_t n) {
    static int ids_allocated;
    if (armed && which == JOB) {
        if (ids_allocated) { assert(n == sizeof(struct race_job)); faults++; return NULL; }
        assert(n == 2 * sizeof(int)); ids_allocated = 1; /* same size as a job on ILP32 */
    }
    return __real_malloc(n);
}
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __wrap_pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg) {
    if (armed && fn == race_thread) {
        launches++;
        if (which == PREFIX) assert(launches <= 2); /* don't spawn a long suffix on a regression */
        if (which == THREAD || which == LIMIT || which == CLAIM || (which == RESUME && launches <= 2)
            || ((which == MIXED || which == PREFIX) && launches == 1) || (which == LATE && launches == 3)) {
            faults++;
            if (which == LATE) assert(!sem_post(&refused));
            return EAGAIN;
        }
        atomic_fetch_add(&workers, 1);
    }
    return __real_pthread_create(t, a, fn, arg);
}
static void starting(void *p, int id, size_t k, size_t n) {
    (void)p; assert(armed && k <= n && id == ids[k-1] && (size_t)++starts == k);
}
static void failed(void *p, int id, const char *why) {
    (void)p; (void)id; assert(!strcmp(why, "no reply")); fails++;
}
static int accepted(void *p, int id) {
    assert(p == &claims && open_claim); claims++;
    return which != CLAIM || id != ids[0];
}
static int probing(void *p, int id, char *why, size_t n) {
    (void)p;
    int i = ids[0] - id; assert(i >= 0 && i < 65536);
    if (armed) inline_n++; else assert(!pthread_setspecific(key, &drained));
    probes++;
    int cur = ++active, old = peak;
    while (old < cur && !atomic_compare_exchange_weak(&peak, &old, cur)) {}
    if (which == FANOUT) {
        assert(!armed && i < POOL_RACE_PAR);
        if (cur == POOL_RACE_PAR) assert(!sem_post(&blocked));
        if (i == POOL_RACE_PAR-1) assert(!sem_wait(&blocked)); else assert(!sem_wait(&release_loser));
    }
    if (which == LATE || which == NORMAL) {
        assert(!armed);
        if (!i) { assert(!sem_post(&blocked) && !sem_wait(&release_loser)); }
        if (i == 1) { assert(!sem_wait(&blocked)); if (which == LATE) assert(!sem_wait(&refused)); }
    }
    int ok = (which == PREFIX && !i) || (which == FANOUT && i == POOL_RACE_PAR-1) || which == NORMAL || which == LATE || which == CLAIM ||
             ((which == THREAD || which == JOB || which == MIXED) && i == 1) || (which == RESUME && i == 2);
    snprintf(why, n, "%s", ok ? "target reply" : "no reply"); active--; return ok ? 0 : -1;
}
int main(int argc, char **argv) {
    assert(argc == 2); which = atoi(argv[1]);
    assert(which >= THREAD && which <= IDS_OOM);
    assert(!pthread_key_create(&key, departed) && !sem_init(&blocked,0,0) && !sem_init(&release_loser,0,0)
           && !sem_init(&refused,0,0) && !sem_init(&drained,0,0));
    for (int i = 0; i < 65536; i++) ids[i] = 65535 - i;
    size_t n = which == LIMIT || which == PREFIX || which == FANOUT ? 65536 : which == LATE || which == RESUME ? 3 : 2;
    int *input = malloc(n * sizeof(*input)); assert(input); memcpy(input, ids, n * sizeof(*input));
    struct pool_race r = {.n=n, .ids=input, .probe=probing, .on_start=starting, .on_fail=failed,
                          .max_par=which == FANOUT ? 0 : which == LATE ? 3 : 2, .stagger_ms=1};
    char why[256]; armed = 1;
    if (which == CTX_OOM || which == IDS_OOM) pool_fail_at = which == CTX_OOM ? 1 : 2;
    int w = race_first(&r, why, sizeof why, accepted, &claims);
    armed = 0; free(input); open_claim = 0; /* late success must not consult caller's claim again */
    for (int j = 0; j < (which == FANOUT ? POOL_RACE_PAR-1 : 1); j++) assert(!sem_post(&release_loser));
    for (int j = 0; j < workers; j++) assert(!sem_wait(&drained));
    printf("case=%d n=%zu winner=%d why=%s starts=%d creates=%d faults=%d probes=%d inline=%d failed=%d claims=%d peak=%d workers=%d\n",
           which,n,w,why,starts,launches,faults,(int)probes,(int)inline_n,(int)fails,claims,(int)peak,(int)workers);
    fflush(stdout);
    assert(!active && peak <= (r.max_par ? r.max_par : POOL_RACE_PAR));
    if (which == CTX_OOM || which == IDS_OOM) {
        assert(w < 0 && *why && !probes && !claims && !starts);
    } else if (which == PREFIX) {
        assert(w == ids[0] && probes == 2 && inline_n == 1 && starts == 2 && faults == 1 && claims == 1);
    } else if (which == FANOUT) {
        assert(w == ids[POOL_RACE_PAR-1] && peak == POOL_RACE_PAR && !inline_n && starts == POOL_RACE_PAR && claims == 1);
    } else if (which == LIMIT) {
        assert(w < 0 && strstr(why, "2 из 65536") && probes == 2 && inline_n == 2 && faults == 3 && starts <= 3 && fails == 2 && !claims);
    } else {
        assert(w == ids[which == RESUME ? 2 : 1] && !strcmp(why,"target reply"));
        assert(claims == (which == CLAIM ? 2 : 1));
        if (which == NORMAL || which == LATE) assert(!inline_n && peak == 2 && probes == 2 && faults == (which == LATE));
        else if (which == MIXED) assert(!inline_n && faults == 1 && probes == 1);
        else assert(inline_n == 2 && faults == 2 && fails == (which == CLAIM ? 0 : which == RESUME ? 2 : 1));
    }
    return 0;
}
