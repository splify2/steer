/* Настоящие форматы netlink, но ни сокета, ни root: те же обработчики, что у дампа и подписки. */
#include "rtnl_internal.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <assert.h>

struct message { struct nlmsghdr h; struct rtmsg rt; unsigned char attrs[256]; };
static void attr(struct message *m, int type, const void *value, size_t n) {
    struct rtattr *a = (void *)((char *)m + NLMSG_ALIGN(m->h.nlmsg_len));
    a->rta_type = type;
    a->rta_len = RTA_LENGTH(n);
    assert(NLMSG_ALIGN(m->h.nlmsg_len) + RTA_ALIGN(a->rta_len) <= sizeof(*m));
    memcpy(RTA_DATA(a), value, n);
    m->h.nlmsg_len = NLMSG_ALIGN(m->h.nlmsg_len) + RTA_ALIGN(a->rta_len);
}
static struct message route(int af, uint32_t table, int prefix, int idx, const char *via, uint32_t metric) {
    struct message m = { .h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), .nlmsg_type = RTM_NEWROUTE },
                         .rt = { .rtm_family = af, .rtm_dst_len = prefix, .rtm_type = RTN_UNICAST } };
    attr(&m, RTA_TABLE, &table, 4);
    attr(&m, RTA_OIF, &idx, 4);
    if (via) {
        unsigned char addr[16];
        assert(inet_pton(af, via, addr) == 1);
        attr(&m, RTA_GATEWAY, addr, af == AF_INET ? 4 : 16);
    }
    attr(&m, RTA_PRIORITY, &metric, 4);
    return m;
}
static void expect(struct rtnl_path_choice *c, const char *via) {
    char buf[INET6_ADDRSTRLEN];
    assert(c->path->len == (c->af == AF_INET ? 4 : 16));
    assert(inet_ntop(c->af, c->path->via, buf, sizeof(buf)) && !strcmp(buf, via));
}
static void check_request(int fam, int table, const char *via) {
    _Alignas(8) uint8_t buf[128];
    int af = fam == 6 ? AF_INET6 : AF_INET;
    unsigned char addr[16];
    if (via) assert(inet_pton(af, via, addr) == 1);
    size_t n = rtnl_default_msg(buf, fam, table, RTN_UNICAST, 7, 0, via ? addr : NULL);
    const struct nlmsghdr *h = (void *)buf;
    const struct rtmsg *rt = NLMSG_DATA(h);
    const struct rtattr *tb[RTA_MAX + 1] = {0};
    assert(h->nlmsg_type == RTM_NEWROUTE && (h->nlmsg_flags & NLM_F_REPLACE) && n == h->nlmsg_len);
    assert(rt->rtm_family == af && rt->rtm_type == RTN_UNICAST && !rt->rtm_dst_len);
    assert(rt->rtm_scope == (via ? RT_SCOPE_UNIVERSE : RT_SCOPE_LINK));
    assert(!!(rt->rtm_flags & RTNH_F_ONLINK) == !!via);
    int left = RTM_PAYLOAD(h);
    for (struct rtattr *a = RTM_RTA(rt); RTA_OK(a, left); a = RTA_NEXT(a, left)) {
        assert(a->rta_type <= RTA_MAX);
        tb[a->rta_type] = a;
    }
    uint32_t t = table, idx = 7;
    assert(tb[RTA_TABLE] && RTA_PAYLOAD(tb[RTA_TABLE]) == 4 && !memcmp(RTA_DATA(tb[RTA_TABLE]), &t, 4));
    assert(tb[RTA_OIF] && RTA_PAYLOAD(tb[RTA_OIF]) == 4 && !memcmp(RTA_DATA(tb[RTA_OIF]), &idx, 4));
    if (via) {
        size_t len = fam == 6 ? 16 : 4;
        assert(tb[RTA_GATEWAY] && RTA_PAYLOAD(tb[RTA_GATEWAY]) == len);
        assert(!memcmp(RTA_DATA(tb[RTA_GATEWAY]), addr, len));
    } else assert(!tb[RTA_GATEWAY]);
}
int main(void) {
    check_request(4, 299, "10.0.2.2");
    check_request(4, 300, "10.0.2.2");
    check_request(6, 300, "fe80::1");
    check_request(4, 299, NULL);
    check_request(6, 300, NULL);
    struct rtnl_path path = { .ifindex = 7 };
    struct rtnl_path_choice c = { .af = AF_INET, .path = &path };
    struct message routes[] = {
        route(AF_INET, 299, 0, 7, "192.0.2.1", 0),        /* своя проба */
        route(AF_INET, 300, 0, 7, "192.0.2.2", 0),        /* старый выход */
        route(AF_INET, RT_TABLE_MAIN, 0, 8, "192.0.2.3", 0),
        route(AF_INET6, RT_TABLE_MAIN, 0, 7, "fe80::1", 0),
        route(AF_INET, RT_TABLE_MAIN, 24, 7, NULL, 0),    /* connected — не шлюз */
        route(AF_INET, RT_TABLE_MAIN, 16, 7, "10.0.0.3", 1),
        route(AF_INET, RT_TABLE_MAIN, 0, 7, "10.0.0.2", 50),
        route(AF_INET, RT_TABLE_MAIN, 0, 7, "10.0.0.1", 10),
    };
    assert(!rtnl_main_path_event(&routes[0].h) && !rtnl_main_path_event(&routes[1].h));
    assert(!rtnl_main_path_event(&routes[4].h));
    assert(rtnl_main_path_event(&routes[5].h));
    for (size_t i = 0; i < 5; i++) rtnl_path_consider(&routes[i].h, &c);
    assert(!path.len);
    rtnl_path_consider(&routes[5].h, &c); expect(&c, "10.0.0.3");
    rtnl_path_consider(&routes[6].h, &c); expect(&c, "10.0.0.2");
    rtnl_path_consider(&routes[7].h, &c); expect(&c, "10.0.0.1");
    rtnl_path_consider(&routes[5].h, &c); rtnl_path_consider(&routes[6].h, &c); expect(&c, "10.0.0.1");
    rtnl_path_reset(&c); assert(!path.len);                    /* оборванный дамп */
    c.af = AF_INET6;
    rtnl_path_consider(&routes[3].h, &c); expect(&c, "fe80::1");
    routes[3].h.nlmsg_type = RTM_DELROUTE;
    assert(rtnl_main_path_event(&routes[3].h));
    rtnl_path_reset(&c);
    c.af = AF_INET;
    struct message mp = route(AF_INET, RT_TABLE_MAIN, 0, 0, NULL, 0);
    struct { struct rtnexthop nh; struct rtattr a; struct in_addr gw; } hops[2] = {0};
    for (size_t i = 0; i < 2; i++) {
        hops[i].nh.rtnh_len = sizeof(hops[i]);
        hops[i].nh.rtnh_ifindex = 8 - (int)i;
        hops[i].a.rta_type = RTA_GATEWAY; hops[i].a.rta_len = RTA_LENGTH(4);
        inet_pton(AF_INET, i ? "10.7.0.1" : "10.8.0.1", &hops[i].gw);
    }
    attr(&mp, RTA_MULTIPATH, hops, sizeof(hops));
    rtnl_path_consider(&mp.h, &c); expect(&c, "10.7.0.1");
    puts("gatewaymatch: шлюзы IPv4, IPv6, multipath, приоритеты и события main — OK");
    return 0;
}
