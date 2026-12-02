/* One offline latency round, compared with an independent, intentionally slow scan. */
#define main tunnelmatch_suite_main
#include "tunnelmatch.c"
#undef main
#include <assert.h>

struct expectation { int node, up; unsigned gen; };
static const char *name(const void *p) { (void)p; return "fixture"; }
static const struct pool_proto proto = { .ops=&f_ops, .name=name };
static uint32_t seed = 81173;
static uint32_t draw(void) { seed ^= seed<<13; seed ^= seed>>17; seed ^= seed<<5; return seed; }

static void oracle(struct expectation *v, const int *pref, int m, int n, int tol) {
    for (int step=0; step<n; ++step) {
        int worst=-1, best=-1;
        int64_t delay=-1;
        for (int i=0; i<n; ++i) {
            int score=v[i].up && v[i].node>=0 ? g_pl.lat[v[i].node] : -1;
            if (score==-2) continue;
            int64_t ms=score<0 ? INT32_MAX : score;
            if (ms>delay) { delay=ms; worst=i; }
        }
        for (int k=0; k<m; ++k) {
            int id=pref[k];
            if (id<0 || g_pl.lat[id]<0 || (best>=0 && g_pl.lat[best]<=g_pl.lat[id])) continue;
            int used=0;
            for (int i=0; i<n; ++i) if (v[i].node==id) { used=1; break; }
            if (!used) best=id;
        }
        if (worst<0 || best<0 || (delay!=INT32_MAX && (int64_t)g_pl.lat[best]+tol>=delay)) return;
        v[worst].node=best; v[worst].up=1; ++v[worst].gen;
    }
}

int main(int argc, char **argv) {
    assert(argc==4);
    int n=atoi(argv[1]), sparse=atoi(argv[2]), oom=atoi(argv[3]);
    int max=n==65536, m=max?n:2*n, extent=sparse ? 65537 : m;
    assert((max && !oom && !sparse) || (n>=16 && n<=1025));
    alarm(45);
    int *nodes=calloc(extent,sizeof *nodes), *pref=calloc(m,sizeof *pref);
    struct expectation *want=calloc(n,sizeof *want);
    assert(nodes && pref && want);
    for (int i=0; i<extent; ++i) nodes[i]=i;
    for (int i=0; i<m; ++i) pref[i]=i;
    pref[m-1]=extent-1;
    struct pool_cfg pc={.proto=&proto,.nodes=nodes,.stride=sizeof *nodes,.sel=pref,.sel_n=m,.first=0,
                        .checked=1,.active=n,.interval_s=3600,.pick=POOL_PICK_LATENCY,.tolerance_ms=0};
    assert(pool_setup(&pc));
    g_pl.said_up=1;
    /* Don't conflate snapshot allocations with the rank-scratch fault injection. */
    g_pl.pub_large=calloc(n,sizeof *g_pl.pub_large); assert(g_pl.pub_large);
    for (int trial=0; trial<(max?1:26); ++trial) {
        int count=m, tol=0;
        for (int id=0; id<extent; ++id) g_pl.lat[id]=100;
        for (int k=0; k<m; ++k) pref[k]=k;
        for (int i=0; i<n; ++i)
            g_pl.slot[i]=(struct pl_slot){.node=i,.up=1,.gen=17,.fails=1,.kick=1,.due=1};
        if (!max && trial==1) { /* Exact tie order for every slot and every spare. */
            for (int k=0; k<m; ++k) { pref[k]=m-1-k; if (k>=n) g_pl.lat[k]=10; }
        } else if (!max && trial==2) { /* Releasing a down owner yields a better spare in the same round. */
            for (int k=0; k<m; ++k) g_pl.lat[k]=k<n?1:-2;
            g_pl.slot[0].up=0; g_pl.lat[n]=100; g_pl.lat[1]=1000;
        } else if (!max && trial==3) { /* A large tolerance must not overflow and cause a move. */
            for (int k=0; k<m; ++k) g_pl.lat[k]=INT32_MAX-(k<n?2:10);
            tol=100;
        } else if (!max && trial>=4) {
            for (int k=0; k<extent; ++k) g_pl.lat[k]=10*(int)(draw()%13);
            for (int k=0; k<m; ++k) {
                int score=(int)(draw()%10)-2;
                if (score<0) g_pl.lat[k]=score;
                pref[k]=draw()%17 ? (int)(draw()%(unsigned)m) : -1;
            }
            for (int i=0; i<n; ++i) {
                g_pl.slot[i].up=!!(draw()%4);
                if (!(draw()%13)) g_pl.slot[i].node=-1;
                else if (!(draw()%9)) g_pl.slot[i].node=0; /* two owners won't free each other's ID */
            }
            if (sparse) { pref[0]=extent-1; g_pl.lat[extent-1]=0; }
            if (trial==4) count=127; /* large slot pool but too few candidates for the index */
            if (count>m) count=m;
            tol=(int)(draw()%4)*10;
        }
        for (int i=0; i<n; ++i)
            want[i]=(struct expectation){g_pl.slot[i].node,g_pl.slot[i].up,g_pl.slot[i].gen};
        if (!max) oracle(want,pref,count,n,tol); /* at max every measured ID is already owned */
        g_pl.live_valid=0; pl_heap_setup(); g_pl.cf.sel_n=count; g_pl.cf.tolerance_ms=tol;
        int eligible=n>=PL_LAT_INDEX_MIN && count>=PL_LAT_INDEX_MIN && extent<=PL_LAT_INDEX_MAX;
        pool_fail_at=oom?1:3;
        pl_lat_rebalance();
        assert(pool_fail_at==(oom?1:3)-eligible); pool_fail_at=0;
        assert(g_pl.deaths==0);
        for (int i=0; i<n; ++i) {
            const struct pl_slot *sl=&g_pl.slot[i];
            assert(sl->node==want[i].node && sl->up==want[i].up && sl->gen==want[i].gen);
            if (sl->gen==17) assert(sl->fails==1 && sl->kick && sl->due==1);
            else assert(!sl->fails && !sl->kick && sl->due==sl->checked_at+3600000);
            assert(!g_pl.dead_at[i]);
            if (!max && trial==1) assert(sl->node==m-1-i);
            if (!max && trial==2 && i<2) assert(sl->node==(i?0:n));
        }
    }
    printf("PASS latency rank slots=%d sparse=%d scratch_oom=%d\n",n,sparse,oom);
    free(nodes); free(pref); free(want); return 0;
}
