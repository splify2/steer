/* Настоящая очередь сторожа, фиктивные маршрут и HTTPS: ни пакета наружу. */
#include "exitwatch.h"
#include "platform.h"
#include "rtnl.h"
#include <stdio.h>
#include <stdatomic.h>
#include <assert.h>
#include <unistd.h>
const struct kind_ops kind_direct={.name="direct"};
static unsigned char gateway=1;
static _Atomic int requests;
static _Atomic long now=2000;
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t clk, struct timespec *ts) {
    if (clk!=CLOCK_MONOTONIC) return __real_clock_gettime(clk,ts);
    *ts=(struct timespec){.tv_sec=now}; return 0;
}
const struct group_cfg *out_group(const struct output *o) { return o->grp.members_n ? &o->grp : NULL; }
const char *out_kind_name(const struct output *o) { (void)o; return "interface"; }
const struct platform_ops *plat(void) { static const struct platform_ops ops={0}; return &ops; }
int rtnl_device_path(int family,const char *dev,struct rtnl_path *r) {
    assert(family==4 && !strcmp(dev,"lo")); r->len=4; r->via[3]=gateway; return 0;
}
int http_exit_trace(const char *dev, uint32_t mark, int v6, struct exit_sample *s, char *why,
                    size_t n,int (*prepare)(int,void *),void *arg) {
    (void)why; (void)n; (void)arg;
    assert(!strcmp(dev,"lo") && mark==0x100000 && !v6 && !prepare);
    requests++;
    return exit_parse("ip=2001:db8::8\nloc=NL\n",s);
}
static void received(const struct output *o) {
    struct exit_sample sample;
    for (int i=0;i<2000;i++) {
        if (exitwatch_sample(o,&sample)) return;
        usleep(1000);
    }
    assert(!"worker did not publish");
}
int main(void) {
    struct output ports[2]={{.name="wan",.device="lo",.mark=0x100000},{.name="unused",.device="lo",.mark=0x200000}};
    struct spec_rule rules[2]={{.out=0},{.out=1,.disabled=1}};
    struct spec s={.out=ports,.out_n=2,.rule=rules,.rule_n=2}; struct exit_sample value;
    exitwatch_sync(&s,5);
    received(ports); assert(requests==1 && exitwatch_sample(ports,&value) && !strcmp(value.ip,"2001:db8::8") && !exitwatch_sample(ports+1,&value));
    exitwatch_sync(&s,5); assert(requests==1);
    gateway=2; exitwatch_sync(&s,5); assert(requests==1 && !exitwatch_sample(ports,&value));
    /* Перенос срока без задержки теста: повтор для нового шлюза и новый длинный интервал. */
    now+=1201;
    exitwatch_sync(&s,1200); received(ports); assert(requests==2);
    now+=1199; exitwatch_sync(&s,1200);
    assert(requests==2);
    rules[0].disabled=1; exitwatch_sync(&s,5); assert(!exitwatch_sample(ports,&value));
    unsigned member=1;
    ports[0].grp.members=&member; ports[0].grp.members_n=1;
    assert(output_trace_used(&s,ports+1) && !output_trace_ref(&s,ports+1,ports));
    rules[1].disabled=0;
    assert(output_trace_ref(&s,ports+1,ports)); /* правило ссылается прямо на член */
    exitwatch_sync(NULL,0); puts("exitwatchmatch: OK");
}
