/* Optional real pl_refill benchmark. Measure the first caller-side flow lock,
 * excluding allocation before it, probe thread CPU, and post-claim publication. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>
static _Thread_local int phase;
static uint64_t start_ns,held;
static size_t sorted;
static int expect;
static uint64_t cpu_ns(void) { struct timespec t; assert(!clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t));
    return (uint64_t)t.tv_sec*1000000000+t.tv_nsec; }
int __real_pthread_mutex_lock(pthread_mutex_t *),__real_pthread_mutex_unlock(pthread_mutex_t *);
int __wrap_pthread_mutex_lock(pthread_mutex_t *m) {
    int rc=__real_pthread_mutex_lock(m); if(!rc && phase==1 && m==&g_pl.mu) { phase=2; start_ns=cpu_ns(); } return rc;
}
int __wrap_pthread_mutex_unlock(pthread_mutex_t *m) {
    if(phase==2 && m==&g_pl.mu) { held=cpu_ns()-start_ns; phase=3; } return __real_pthread_mutex_unlock(m);
}
void __real_qsort(void *,size_t,size_t,int (*)(const void *,const void *));
void __wrap_qsort(void *p,size_t n,size_t width,int (*cmp)(const void *,const void *)) {
    if(phase) sorted=n;
    __real_qsort(p,n,width,cmp);
}
static int probe(const void *p,int t,char *why,size_t cap) {
    (void)t;(void)why;(void)cap; return *(const int *)p==expect?0:-1;
}
static const char *name(const void *p) { (void)p;return "fixture"; }
int main(int argc,char **argv) {
    assert(argc==3); int n=atoi(argv[1]), free_n=atoi(argv[2]), slots=n-free_n;
    assert(n>=16 && n<=65536 && slots>=2 && free_n>1); alarm(45);
    int *ids=malloc(n*sizeof *ids); assert(ids); for(int i=0;i<n;i++) ids[i]=i;
    struct pool_proto proto={.ops=&f_ops,.probe=probe,.name=name};
    struct pool_cfg pc={.proto=&proto,.nodes=ids,.stride=sizeof *ids,.sel=ids,.sel_n=n,
                         .first=0,.checked=1,.active=slots,.pick=POOL_PICK_LATENCY,.interval_s=3600};
    assert(pool_setup(&pc)); expect=slots; uint32_t v=7143;
    for(int i=0;i<n;i++) { v=v*1664525u+1013904223u; g_pl.lat[i]=(int)(v>>10);
        if(i>=slots && g_pl.lat[i]<g_pl.lat[expect]) expect=i; }
    for(int i=0;i<slots;i++) { pl_slot_set(&g_pl.slot[i],i,1); pl_rescheduled(i); }
    uint64_t total=0; int rounds=16;
    for(int i=0;i<=rounds;i++) {
        pl_slot_set(&g_pl.slot[0],0,0); pl_rescheduled(0); phase=1; sorted=0;
        assert(pl_refill(0,0) && phase==3 && g_pl.slot[0].up && g_pl.slot[0].node==expect);
        phase=0; assert(sorted==(size_t)n || sorted==(size_t)free_n); if(i) total+=held;
    }
    printf("%d,%d,%zu,%d,%.3f\n",n,free_n,sorted,rounds,(double)total/rounds/1000); free(ids); return 0;
}
