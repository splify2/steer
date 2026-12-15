/* Один фоновый поток на все устройства. Очередь состоит из копий имён и меток,
 * не из указателей в спеку. По окончании запроса сверяем поколение пути. */
#define _GNU_SOURCE
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include "exitwatch.h"
#include <stdio.h>
#include "platform.h"
#include "rtnl.h"
#include "thrstack.h"
#pragma weak http_exit_trace

enum { REFRESH = 600 };
struct path {
    char name[32], dev[32];
    struct rtnl_path route, route6;
    struct in6_addr local6;
    int v4, v6;
    struct in_addr local;
    uint32_t mark;
};
struct entry {
    struct path path;
    struct exit_sample sample;
    unsigned long gen;
    long last, due, interval;
};
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static struct entry *entries;
static size_t count;
static int running;
static unsigned long generation;
static long mono(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t); return t.tv_sec; }

static int measure_family(const struct path *p, int v6, struct exit_sample *s) {
    char why[160];
    return http_exit_trace(p->dev, p->mark, v6, s, why, sizeof why, NULL, NULL) == 0;
}
static void *worker(void *unused) {
    (void)unused;
    pthread_mutex_lock(&mu);
    for (;;) {
        long now=mono(); size_t i=0;
        while (i<count && entries[i].due>now) i++;
        if (i==count) break;
        struct entry job=entries[i];
        entries[i].last=now; entries[i].due=now+job.interval;
        pthread_mutex_unlock(&mu);
        struct exit_sample s;
        int ok=(job.path.v4 && measure_family(&job.path,0,&s)) ||
               (job.path.v6 && measure_family(&job.path,1,&s));
        pthread_mutex_lock(&mu);
        for (i=0;ok && i<count;i++) if (entries[i].gen==job.gen) { entries[i].sample=s; break; }
    }
    running=0;
    pthread_mutex_unlock(&mu);
    return NULL;
}
static int device_path(const struct output *o, const struct ifaddrs *ifa, struct path *p) {
    if (o->failed || (out_group(o) && !out_group(o)->shown) || out_owned_by(o,"warpbox",NULL)) return 0; /* WARP уже измерил свои устройства */
    const char *kind=out_kind_name(o);
    int iface=!strcmp(kind,"interface"), direct=!strcmp(kind,"direct");
    if (!direct && !iface && strcmp(kind,"awg") && strcmp(kind,"xsteer") && strcmp(kind,"plugin-device")) return 0;
    snprintf(p->name,sizeof p->name,"%s",o->name);
    p->mark=direct ? plat()->self_mark : o->mark;
    if (direct) { p->v4=p->v6=1; return 1; }
    if (!o->mark || !o->device[0]) return 0;
    snprintf(p->dev,sizeof p->dev,"%s",o->device);
    p->v4=!iface || !rtnl_device_path(4,p->dev,&p->route);
    if (!(p->route.ifindex=(int)if_nametoindex(p->dev))) return 0;
    for (;ifa;ifa=ifa->ifa_next) {
        if (!ifa->ifa_addr || strcmp(ifa->ifa_name,p->dev)) continue;
        if (ifa->ifa_addr->sa_family==AF_INET) p->local=((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
        if (ifa->ifa_addr->sa_family==AF_INET6) {
            struct in6_addr a=((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
            if (!IN6_IS_ADDR_LINKLOCAL(&a) && !IN6_IS_ADDR_LOOPBACK(&a)) p->local6=a;
        }
    }
    p->v6=!IN6_IS_ADDR_UNSPECIFIED(&p->local6) && out_route6(o) && (!iface || !rtnl_device_path(6,p->dev,&p->route6));
    return p->v4 || p->v6;
}
void exitwatch_sync(const struct spec *sp, long period) {
    if (!http_exit_trace) return;
    struct entry *next = sp ? calloc(sp->out_n ? sp->out_n : 1,sizeof *next) : NULL;
    if (sp && !next) return;
    size_t n=0;
    struct ifaddrs *ifa=NULL;
    if (sp) getifaddrs(&ifa);
    for (size_t i=0;sp && i<sp->out_n;i++)
        if (output_trace_used(sp,&sp->out[i]) && device_path(&sp->out[i],ifa,&next[n].path)) n++;
        else memset(&next[n],0,sizeof *next);
    if (ifa) freeifaddrs(ifa);
    pthread_mutex_lock(&mu);
    int pending=0; long now=mono();
    for (size_t i=0;i<n;i++) {
        next[i].gen=++generation;
        for (size_t j=0;j<count;j++) if (!strcmp(entries[j].path.name,next[i].path.name)) {
            if (!memcmp(&entries[j].path,&next[i].path,sizeof(struct path))) next[i]=entries[j];
            else { next[i].last=entries[j].last; next[i].due=entries[j].last+period; }
            break;
        }
        if (next[i].last && next[i].due<next[i].last+period) next[i].due=next[i].last+period;
        next[i].interval=period>REFRESH ? period : REFRESH;
        pending |= next[i].due<=now;
    }
    free(entries); entries=next; count=n;
    if (!running && pending) {
        pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a,PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&a,thread_stack(256*1024)); pthread_t t;
        running=!pthread_create(&t,&a,worker,NULL); pthread_attr_destroy(&a);
    }
    pthread_mutex_unlock(&mu);
}
int exitwatch_sample(const struct output *o, struct exit_sample *s) {
    int ok=0;
    pthread_mutex_lock(&mu);
    for (size_t i=0;i<count;i++) if (entries[i].sample.at && !strcmp(entries[i].path.name,o->name) &&
        !strcmp(entries[i].path.dev,o->device) && (!o->device[0] || entries[i].path.mark==o->mark)) {
        *s=entries[i].sample; ok=1; break;
    }
    pthread_mutex_unlock(&mu); return ok;
}
