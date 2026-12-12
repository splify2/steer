/* Kernel and TLS fixtures: no actual socket or DNS I/O. */
#define _GNU_SOURCE
#include "httpc.h"
#include "wbhttps.h"
#include "wbreg.h"
#include <linux/rtnetlink.h>
#include <poll.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
static int calls, fail, named, table, queue_on, lookups, lose_api, short_route;
int __wrap_socket(int d, int t, int p) {
    assert(d == AF_NETLINK && (t & SOCK_NONBLOCK) && p == NETLINK_ROUTE);
    return 17;
}
int __wrap_close(int fd) { assert(fd == 17); return 0; }
int __wrap_poll(struct pollfd *p, nfds_t n, int ms) {
    assert(n == 1 && p->fd == 17 && p->events == POLLIN && ms > 0 && ms <= 200);
    return 1;
}
ssize_t __wrap_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *sa, socklen_t sl) {
    (void)flags; (void)sl;
    assert(fd == 17 && sa->sa_family == AF_NETLINK);
    const struct nlmsghdr *h = buf;
    const struct rtmsg *rt = NLMSG_DATA(h);
    assert(h->nlmsg_type == RTM_GETROUTE && rt->rtm_family == AF_INET && rt->rtm_flags == RTM_F_LOOKUP_TABLE);
    int len = RTM_PAYLOAD(h);
    int mark_seen = 0, dest_seen = 0;
    for (struct rtattr *a = RTM_RTA(rt); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        uint32_t v;
        assert(RTA_PAYLOAD(a) == sizeof v);
        memcpy(&v, RTA_DATA(a), sizeof v);
        if (a->rta_type == RTA_MARK) { assert(v == 123); mark_seen++; }
        if (a->rta_type == RTA_DST) {
            assert(v == inet_addr(lookups == 0 ? "1.1.1.1" : "192.0.2.1"));
            dest_seen++;
        }
    }
    assert(mark_seen == 1 && dest_seen == 1);
    lookups++;
    return n;
}
ssize_t __wrap_recvfrom(int fd, void *b, size_t n, int f, struct sockaddr *sa, socklen_t *sl) {
    (void)f; (void)sl;
    struct { struct nlmsghdr h; struct rtmsg rt; struct rtattr a; uint32_t table; } r = {
        .h = {.nlmsg_len = sizeof r, .nlmsg_type = RTM_NEWROUTE}, .rt = {.rtm_type = RTN_UNICAST},
        .a = {.rta_type = RTA_TABLE, .rta_len = RTA_LENGTH(4)}, .table = lose_api && lookups == 2 ? 254 : table};
    assert(fd == 17 && n >= sizeof r && ((struct sockaddr_nl *)sa)->nl_pid == 0);
    if (short_route) {
        r.h.nlmsg_len = NLMSG_HDRLEN;
        r.rt.rtm_table = table;
    }
    memcpy(b, &r, sizeof r);
    return sizeof r;
}
FILE *__wrap_fopen(const char *path, const char *mode) {
    assert(!strcmp(path, "/proc/net/netfilter/nfnetlink_queue") && !strcmp(mode, "re"));
    static char live[] = "4300 12345 0 2 65535 0 0 0 1\n", down[] = "4309 12345 0 2 65535 0 0 0 1\n";
    char *s = queue_on ? live : down;
    return fmemopen(s, strlen(s), "r");
}
int http_get_tracked(const struct http_req *q, struct http_resp *r, char *why, size_t n, int *sent) {
    (void)why;
    (void)n;
    assert(q->mark == 123 && (named ? !q->dev : q->dev && !strcmp(q->dev, "slot0")) && q->max_redirects < 0);
    assert(q->total_ms > 0 && q->total_ms <= 123);
    memset(r, 0, sizeof *r);
    r->status = 200;
    const char *body = "ok";
    if (++calls == 1) {
        assert(!strcmp(q->url, "https://cloudflare-dns.com/dns-query?name=api.example&type=A") &&
               !strcmp(q->addr, "1.1.1.1") && !sent && !q->body);
        if (fail)
            return -1;
        body = "{\"Status\":0,\"Answer\":[{\"type\":5},{\"type\":1,\"data\":\"192.0.2.1\"}]}";
    } else {
        assert(calls == 2 && !strcmp(q->url, "https://api.example/test") && !strcmp(q->addr, "192.0.2.1") && sent);
        *sent = 1;
    }
    return q->body_cb(q->cb_arg, body, strlen(body));
}
const char *http_resp_header(const struct http_resp *r, const char *name, size_t *n) {
    (void)r;
    (void)name;
    (void)n;
    return NULL;
}
void http_resp_free(struct http_resp *r) { (void)r; }
/* В сборке с санитайзерами glibc может вызвать проверяемый вариант напрямую. */
int __wrap___poll_chk(struct pollfd *p, nfds_t n, int ms, size_t bytes) {
    assert(n <= bytes / sizeof *p);
    return __wrap_poll(p, n, ms);
}
ssize_t __wrap___recvfrom_chk(int fd, void *b, size_t n, size_t cap, int flags, struct sockaddr *sa, socklen_t *sl) {
    assert(n <= cap);
    return __wrap_recvfrom(fd, b, n, flags, sa, sl);
}
int main(void) {
    struct wb_route rt = {.mark = 123, .dev = "slot0"};
    struct wb_req q = {.host = "api.example", .method = "POST", .path = "/test", .body = "{}", .body_n = 2, .timeout_ms = 123};
    struct wb_delivery d;
    struct wb_resp r;
    char why[100];
    assert(!wb_https_tracked(&q, &rt, &r, why, sizeof why, &d) && calls == 2 && d.sent);
    wb_resp_free(&r);
    calls = 0;
    fail = 1;
    assert(wb_https_tracked(&q, &rt, &r, why, sizeof why, &d) && calls == 1 && !d.sent);
    named = 1;
    fail = calls = 0;
    struct wb_reg_path p = {.name = "finka", .mark = 123, .table = 201};
    table = 254;
    assert(wb_reg_https(&q, &p, &r, why, sizeof why, &d) && !calls && !d.sent && lookups == 1);
    table = 201;
    lookups = 0;
    short_route = 1;
    assert(wb_reg_https(&q, &p, &r, why, sizeof why, &d) && !calls && !d.sent && lookups == 1);
    short_route = lookups = 0;
    lose_api = 1;
    assert(wb_reg_https(&q, &p, &r, why, sizeof why, &d) && calls == 1 && !d.sent && lookups == 2);
    calls = lookups = lose_api = 0;
    assert(!wb_reg_https(&q, &p, &r, why, sizeof why, &d) && calls == 2 && d.sent && lookups == 2);
    wb_resp_free(&r);
    calls = 0;
    p.table = 0;
    p.queue = 4301;
    assert(wb_reg_https(&q, &p, &r, why, sizeof why, &d) && !calls && !d.sent);
    queue_on = 1;
    assert(!wb_reg_https(&q, &p, &r, why, sizeof why, &d) && calls == 2 && d.sent);
    wb_resp_free(&r);
    puts("PASS bootstrap and POST share mark/device, original TLS name; failed DNS, released routes and inactive NFQUEUE send no POST");
}
