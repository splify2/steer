/* Exercise the real recovery and claim. Pause at the sort, not at a network timeout. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>

static const int ids[] = {0,1,2,3,4,5,6,7}, sel[] = {2,4,0,4,-1,6,3,2,1,7,5};
static int compete, leave_scores, progress, first_id = -1, sorted;
static const char *name(const void *p) { (void)p; return "fixture"; }
static int probe(const void *p, int t, char *why, size_t cap) {
    (void)t; (void)why; (void)cap; int empty = -1;
    __atomic_compare_exchange_n(&first_id,&empty,*(const int *)p,0,__ATOMIC_RELAXED,__ATOMIC_RELAXED);
    return 0;
}
static void *assign(void *arg) {
    (void)arg;
    int rc = pthread_mutex_trylock(&g_pl.mu);
    assert(!rc || rc == EBUSY);
    if (rc) return NULL;
    struct flow_key key = {.dst=1}; assert(pl_pick(&key)==1); pl_kick(1); progress=1;
    /* The next sample can change scores before sorting ENDS. The current
     * recovery must use only its snapshot; a concurrent claim remains binding. */
    if (!leave_scores) { g_pl.lat[7]=200; g_pl.lat[6]=0; }
    if (compete) { pl_slot_set(&g_pl.slot[1],7,1); pl_rescheduled(1); }
    pthread_mutex_unlock(&g_pl.mu); return NULL;
}
void __real_qsort(void *,size_t,size_t,int (*)(const void *,const void *));
void __wrap_qsort(void *p,size_t n,size_t width,int (*cmp)(const void *,const void *)) {
    pthread_t t; assert(!sorted); sorted=(int)n;
    assert(!pthread_create(&t,NULL,assign,NULL) && !pthread_join(t,NULL));
    __real_qsort(p,n,width,cmp);
}
int main(int argc,char **argv) {
    assert(argc==2); alarm(10);
    int mode=atoi(argv[1]); assert(mode>=0 && mode<=6);
    struct pool_proto proto={.ops=&f_ops,.probe=probe,.name=name};
    struct pool_cfg pc={.proto=&proto,.nodes=ids,.stride=sizeof *ids,.sel=sel,.sel_n=sizeof sel/sizeof *sel,
        .first=0,.active=2,.checked=1,.pick=mode==4?POOL_PICK_ORDER:POOL_PICK_LATENCY};
    assert(pool_setup(&pc)); pl_slot_set(&g_pl.slot[0],0,0); pl_slot_set(&g_pl.slot[1],1,1);
    int scores[]={0,0,48,-1,48,7,-2,7}; memcpy(g_pl.lat,scores,sizeof scores);
    compete=mode==1; leave_scores=mode!=0;
    if(mode==2 || mode==6) { for(int i=2;i<8;i++) g_pl.lat[i]=-1; if(mode==2) g_pl.lat[6]=-2; }
    if(mode==3) pool_fail_at=3; /* optional rank keys; still test the first free preferred node */
    assert(pl_refill(0,mode==5));
    int expect=mode==1?5:mode==2?6:mode==3||mode==4||mode==6?2:mode==5?0:7;
    int first=__atomic_load_n(&first_id,__ATOMIC_RELAXED);
    printf("mode=%d sorted=%d progress=%d first=%d installed=%d other=%d\n",mode,sorted,progress,
           first,g_pl.slot[0].node,g_pl.slot[1].node);
    if ((mode==3 || mode==4) ? sorted || pool_fail_at : sorted!=6 || !progress) return 1;
    return !(g_pl.slot[0].up && g_pl.slot[0].node==expect && first==(compete?7:expect) &&
             g_pl.slot[1].up && g_pl.slot[1].node==(compete?7:1));
}
