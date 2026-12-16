/* Standalone bounded scheduler regression, using the existing tunnel fixture. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>

static int ids[65537], probe_action;
static int sched_probe(const void *p, int t, char *why, size_t cap) {
    assert(t == 8); (void)p;
    if (probe_action >= 2) { /* concurrent kick during an unlocked probe */
        pthread_mutex_lock(&g_pl.mu); pl_kick(0); pthread_mutex_unlock(&g_pl.mu);
    }
    if (probe_action == 2) pl_lat_rebalance(); /* retire the re-kicked node before its probe returns */
    snprintf(why, cap, "fixture"); return probe_action == 3 ? 0 : -1;
}
static const char *sched_name(const void *p) { (void)p; return "fixture"; }
static const struct pool_proto pr = { .ops=&f_ops, .name=sched_name, .probe=sched_probe };
static void setup(int n, int checked, int oom) {
    for (int i=0; i<=n; i++) ids[i]=i;
    struct pool_cfg pc={.proto=&pr,.nodes=ids,.stride=sizeof *ids,.sel=ids,.sel_n=(size_t)n+(n==PL_HEAP_MIN),
        .first=0,.checked=checked,.active=n,.interval_s=60};
    if (oom) { /* Optional heap is the final setup allocation. Do not count unrelated arrays by hand. */
        pool_fail_at=1000; assert(pool_setup(&pc) && g_pl.heap);
        int target=1000-pool_fail_at; assert(target>0);
        assert(!pthread_cond_destroy(&g_pl.cv)); free(g_pl.slot); pool_fail_at=target;
    }
    assert(pool_setup(&pc) && !pool_fail_at);
    assert(!!g_pl.heap == (n>=PL_HEAP_MIN && !oom));
    g_pl.said_up=1;
}
/* Independent scan oracle; check the predicted sleep root as well as dispatch. Under mu. */
static void verify(void) {
    int kick=-1, best=0;
    for (int j=0; j<g_pl.n; j++) {
        struct pl_slot *s=&g_pl.slot[j];
        if (kick<0 && s->kick && s->up && s->node>=0) kick=j;
        if (s->due < g_pl.slot[best].due) best=j;
        if (g_pl.heap) assert((g_pl.heap+g_pl.n)[g_pl.heap[j]]==j);
    }
    if (kick>=0) best=kick;
    if (g_pl.heap) assert(g_pl.heap[0]==best);
    if (kick>=0 || g_pl.slot[best].due<=pl_now_ms()) assert(pl_next()==best);
}
static void randomized(int n) {
    uint32_t v=0x9e3779b9; uint64_t future=pl_now_ms()+600000;
    pthread_mutex_lock(&g_pl.mu);
    pool_fail_at=1;  /* no new allocation on any mutation or selection */
    for (int k=0; k<(n==65536?64:2000); k++) {
        v^=v<<13; v^=v>>17; v^=v<<5;
        int i=(int)(v%(unsigned)n); struct pl_slot *s=&g_pl.slot[i];
        switch ((v>>16)%6) {
            case 0: pl_kick(i); break;
            case 1: s->kick=0; pl_rescheduled(i); break;
            case 2: pl_slot_set(s, (v&32)?i:-1, !!(v&64)); pl_rescheduled(i); break;
            default: s->due=((v&16)?future:0)+(v%4); pl_rescheduled(i); break;
        }
        verify();
    }
    assert(pool_fail_at==1); pool_fail_at=0;
    pthread_mutex_unlock(&g_pl.mu);
}
static void *waiting(void *x) {
    int *out=x; pthread_mutex_lock(&g_pl.mu); *out=pl_next(); pthread_mutex_unlock(&g_pl.mu); return NULL;
}
static void wake_case(int kick) {
    uint64_t far=pl_now_ms()+600000; int last=g_pl.n-1, result=-1;
    pthread_mutex_lock(&g_pl.mu);
    for (int i=0;i<g_pl.n;++i) {
        g_pl.slot[i]=(struct pl_slot){.node=i,.up=1,.due=far}; pl_rescheduled(i);
    }
    if (!kick) { pl_slot_set(&g_pl.slot[last],-1,0); pl_rescheduled(last); }
    pthread_mutex_unlock(&g_pl.mu);
    pthread_t t; assert(!pthread_create(&t,NULL,waiting,&result));
    for (;;) {
        pthread_mutex_lock(&g_pl.mu);
        if (g_pl.wait_due==far) break; /* condwait has released mu; no missed-signal race */
        pthread_mutex_unlock(&g_pl.mu); usleep(100);
    }
    if (kick) { pl_kick(last); pl_kick(last); pthread_mutex_unlock(&g_pl.mu); }
    else {
        /* A real external claim advances the minimum; waiting for the old deadline would hang. */
        g_pl.cf.interval_s=1; struct pl_recovery r={.i=last,.prev=-1,.gen=g_pl.slot[last].gen};
        pthread_mutex_unlock(&g_pl.mu); assert(pl_claim(&r,last) && r.installed); g_pl.cf.interval_s=60;
    }
    assert(!pthread_join(t,NULL) && result==last && !g_pl.wait_due);
}
static void transitions(void) {
    uint64_t far=pl_now_ms()+600000; const int n=g_pl.n;
    pthread_mutex_lock(&g_pl.mu);
    for (int j=0;j<n;++j) {
        g_pl.slot[j]=(struct pl_slot){.node=j,.up=1,.due=far,.retry=15}; pl_rescheduled(j);
    }
    g_pl.slot[0].due=0; pl_rescheduled(0); g_pl.slot[1].due=0; pl_rescheduled(1);
    pl_slot_set(&g_pl.slot[2],-1,1); pl_rescheduled(2); pl_kick(2); /* not assigned */
    pl_slot_set(&g_pl.slot[3],3,0); pl_rescheduled(3); pl_kick(3);  /* down */
    pl_kick(n-1); pl_kick(n-2); assert(pl_next()==n-2);
    g_pl.slot[n-2].kick=0; pl_rescheduled(n-2); assert(pl_next()==n-1);
    g_pl.slot[n-1].kick=0; pl_rescheduled(n-1); assert(pl_next()==0);
    for (int j=2;j<=3;++j) { g_pl.slot[j].kick=0; pl_slot_set(&g_pl.slot[j],j,1); pl_rescheduled(j); }
    assert(pl_next()==0); pthread_mutex_unlock(&g_pl.mu);
    probe_action=0; pl_check(0); assert(g_pl.slot[0].due==g_pl.slot[0].checked_at+3000);
    pthread_mutex_lock(&g_pl.mu); verify(); assert(pl_next()==1); pthread_mutex_unlock(&g_pl.mu);
    probe_action=3; pl_check(0); /* late kick survives successful reschedule */
    pthread_mutex_lock(&g_pl.mu); verify(); assert(pl_next()==0); pthread_mutex_unlock(&g_pl.mu);
    /* Force a real rebind of #0 during its probe, no unassigned pool-sized search. */
    g_pl.cf.sel=ids+n; g_pl.cf.sel_n=1; g_pl.cf.tolerance_ms=0;
    pthread_mutex_lock(&g_pl.mu);
    for (int j=0;j<n;j++) g_pl.lat[j]=50;
    g_pl.lat[0]=100; g_pl.lat[n]=1;
    pthread_mutex_unlock(&g_pl.mu);
    probe_action=2; pl_check(0); assert(g_pl.slot[0].node==n && !g_pl.slot[0].fails && !g_pl.slot[0].kick);
    pthread_mutex_lock(&g_pl.mu); verify(); pthread_mutex_unlock(&g_pl.mu);
    g_pl.cf.sel_n=0; probe_action=4; g_pl.slot[0].fails=1;
    pl_check(0); assert(!g_pl.slot[0].up && g_pl.slot[0].retry==30);
    assert(g_pl.slot[0].due>=g_pl.slot[0].checked_at+15000);
    pthread_mutex_lock(&g_pl.mu); verify(); assert(pl_next()==1); pthread_mutex_unlock(&g_pl.mu);
    /* An empty overdue slot moves behind #1 on failed refill. */
    pthread_mutex_lock(&g_pl.mu); g_pl.slot[1].due=1; pl_rescheduled(1);
    pl_slot_set(&g_pl.slot[0],-1,0); g_pl.slot[0].due=0; pl_rescheduled(0);
    assert(pl_next()==0); pthread_mutex_unlock(&g_pl.mu);
    pl_check(0); pthread_mutex_lock(&g_pl.mu); verify(); assert(pl_next()==1); pthread_mutex_unlock(&g_pl.mu);
}
int main(int argc, char **argv) {
    assert(argc==4); int n=atoi(argv[1]), checked=atoi(argv[2]), oom=atoi(argv[3]);
    assert(n>=2 && n<=65536); alarm(12); setup(n,checked,oom);
    pthread_mutex_lock(&g_pl.mu); verify(); assert(pl_next()==checked); pthread_mutex_unlock(&g_pl.mu);
    randomized(n); wake_case(1); wake_case(0); if (n==PL_HEAP_MIN) transitions();
    if (oom) { /* next setup recovers; no live watcher left in this fixture */
        assert(!pthread_cond_destroy(&g_pl.cv)); free(g_pl.slot); setup(n,checked,0);
        pthread_mutex_lock(&g_pl.mu); verify(); pthread_mutex_unlock(&g_pl.mu);
    }
    printf("PASS slots=%d checked=%d oom=%d\n",n,checked,oom); return 0;
}
