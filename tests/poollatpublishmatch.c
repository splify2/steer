/* Pause just the real writer's fprintf, not the kernel or an actual filesystem. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>
#include <stdarg.h>

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int phase, resume_at, commit_observed, commit_busy, measured;
static _Thread_local int writer, last_phase, measuring, probes, locks_after_probe;
int __real_pthread_mutex_lock(pthread_mutex_t *);

/* Fail the optional worker array so the real measurement collects all six
 * samples on its caller. The first lock after the last callback writes its
 * sample; the next begins score commit. Observe without taking either lock
 * out of order. An unblocked commit must FINISH before we resume the writer. */
int __wrap_pthread_mutex_lock(pthread_mutex_t *mu) {
    if (measuring && probes == 2*PL_LAT_SAMPLES && ++locks_after_probe == 2) {
        int rc = pthread_mutex_trylock(mu);
        assert(rc == 0 || rc == EBUSY);
        if (!rc) pthread_mutex_unlock(mu);
        __real_pthread_mutex_lock(&gate);
        commit_busy = rc == EBUSY; commit_observed = 1;
        pthread_cond_broadcast(&cv); pthread_mutex_unlock(&gate);
    }
    return __real_pthread_mutex_lock(mu);
}
static void stall(int n) {
    if (last_phase >= n) return;
    last_phase = n;
    pthread_mutex_lock(&gate);
    phase = n; pthread_cond_broadcast(&cv);
    while (resume_at < n) pthread_cond_wait(&cv, &gate);
    pthread_mutex_unlock(&gate);
}
static void on_format(const char *fmt) {
    if (writer) {
        if (!strcmp(fmt, "%s\"%d\":%d")) stall(1);
        if (!strcmp(fmt, ",\"lat_stat\":{\"samples\":%d,\"nodes\":{")) stall(2);
        if (!strcmp(fmt, "%s\"%d\":{\"ms\":%d,\"jitter\":%d,\"loss\":%d}")) stall(3);
    }
}
int __wrap_fprintf(FILE *f, const char *fmt, ...) {
    on_format(fmt);
    va_list ap; va_start(ap, fmt); int rc = vfprintf(f, fmt, ap); va_end(ap); return rc;
}
int __wrap___fprintf_chk(FILE *f, int fortify, const char *fmt, ...) {
    (void)fortify; on_format(fmt);
    va_list ap; va_start(ap, fmt); int rc = vfprintf(f, fmt, ap); va_end(ap); return rc;
}
static void wait_at(int n) {
    pthread_mutex_lock(&gate); while (phase < n) pthread_cond_wait(&cv, &gate); pthread_mutex_unlock(&gate);
}
static void resume(int n) {
    pthread_mutex_lock(&gate); resume_at = n; pthread_cond_broadcast(&cv); pthread_mutex_unlock(&gate);
}
static int can_pick(void) {
    int rc = pthread_mutex_trylock(&g_pl.mu);
    if (rc == EBUSY) return 0;
    assert(!rc);
    struct flow_key key = {.dst=1};
    int i = pl_pick(&key); assert(i==0 || i==1);
    pl_kick(i);
    pthread_mutex_unlock(&g_pl.mu); return 1;
}
static const char *name(const void *p) { (void)p; return "🇫🇮 📱 ⭐️ ✨ Мобильный узел Финляндия #1"; }
static int fail(const void *p, int t, char *why, size_t cap) {
    (void)p; (void)t; (void)why; (void)cap; ++probes; return -1;
}
static void *publish(void *unused) { (void)unused; writer=1; pl_publish(); return NULL; }
static void *measure(void *unused) {
    (void)unused; measuring=1; pool_fail_at=1; pl_lat_measure(); measuring=0;
    assert(!pool_fail_at && probes==2*PL_LAT_SAMPLES);
    __atomic_add_fetch(&g_pl.lat_round, 1, __ATOMIC_RELAXED);
    pthread_mutex_lock(&gate); measured=1; pthread_cond_broadcast(&cv); pthread_mutex_unlock(&gate);
    return NULL;
}
int main(int argc, char **argv) {
    assert(argc==3); alarm(10);
    int ids[] = {0, 1};
    struct pool_proto proto = {.ops=&f_ops, .name=name, .tag="fixture", .probe=fail};
    struct pool_cfg pc = {.proto=&proto,.nodes=ids,.stride=sizeof *ids,.sel=ids,.sel_n=2,.active=2,
                          .first=0,.checked=1,.pick=POOL_PICK_LATENCY,.out="fixture",.by=POOL_BY_SITE};
    assert(pool_setup(&pc)); pool_set_status_path(argv[1]);
    pl_slot_set(&g_pl.slot[1],1,1);
    for (int i=0; i<2; ++i) { g_pl.lat[i]=31+26*i; g_pl.lst[i]=(struct pl_lstat){.ms=g_pl.lat[i]}; }
    g_pl.slot[0].geo=(struct exit_sample){.at=1,.cc="FI",.ip="192.0.2.1"};
    g_pl.slot[0].geo_index=g_pl.slot[0].node; g_pl.slot[0].geo_gen=g_pl.slot[0].gen;
    pthread_t pub, sam;
    assert(!pthread_create(&pub,NULL,publish,NULL));
    wait_at(1); int first=can_pick(); resume(1);
    wait_at(2); assert(!pthread_create(&sam,NULL,measure,NULL));
    pthread_mutex_lock(&gate);
    while (!commit_observed || (!commit_busy && !measured)) pthread_cond_wait(&cv,&gate);
    pthread_mutex_unlock(&gate); resume(2);
    wait_at(3); int second=can_pick(); resume(3);
    assert(!pthread_join(pub,NULL) && !pthread_join(sam,NULL));
    assert(!rename(argv[1],argv[2])); pl_publish();
    printf("flow lock available at score/stat write: %d/%d; concurrent commit busy: %d\n",first,second,commit_busy);
    return !(first && second);
}
