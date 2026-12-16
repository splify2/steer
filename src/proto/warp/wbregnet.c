/* Registration-specific route checks around the stable HTTPS/net1 interface. */
#define _GNU_SOURCE
#include "wbdns.h"
#include "wbreg.h"
#include <linux/rtnetlink.h>
#include <poll.h>
#include <time.h>
#include <unistd.h>

/* A released/dead output must not turn its marked HTTPS into another WAN
 * attempt. Check the kernel's actual IPv4 lookup, not just device presence. */
static int route_live(const struct wb_reg_path *r, const char *addr, int wait_ms) {
    if (r->queue) {
        FILE *f = fopen("/proc/net/netfilter/nfnetlink_queue", "re");
        if (!f) return 0;
        char line[256];
        unsigned q, peer;
        int ok = 0;
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "%u %u", &q, &peer) == 2 && peer && q == (unsigned)(r->queue - 1)) {
                ok = 1;
                break;
            }
        fclose(f);
        return ok;
    }
    if (!r->table) return 1;
    struct in_addr dst;
    if (!addr || inet_pton(AF_INET, addr, &dst) != 1) return 0;
    struct {
        struct nlmsghdr h;
        struct rtmsg rt;
        struct { struct rtattr a; uint32_t v; } ip, mark;
    } q = {.h = {.nlmsg_len = sizeof q, .nlmsg_type = RTM_GETROUTE, .nlmsg_flags = NLM_F_REQUEST},
           .rt = {.rtm_family = AF_INET, .rtm_dst_len = 32, .rtm_flags = RTM_F_LOOKUP_TABLE},
           .ip = {{RTA_LENGTH(4), RTA_DST}, dst.s_addr}, .mark = {{RTA_LENGTH(4), RTA_MARK}, r->mark}};
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return 0;
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    struct pollfd p = {.fd = fd, .events = POLLIN};
    union { struct nlmsghdr h; char bytes[2048]; } buf;
    socklen_t sl = sizeof kernel;
    int n = sendto(fd, &q, sizeof q, 0, (void *)&kernel, sl) == sizeof q &&
                    poll(&p, 1, wait_ms < 200 ? wait_ms : 200) > 0
                ? (int)recvfrom(fd, buf.bytes, sizeof buf.bytes, 0, (void *)&kernel, &sl) : -1;
    close(fd);
    if (kernel.nl_pid || n < (int)NLMSG_LENGTH(sizeof(struct rtmsg)) || !NLMSG_OK(&buf.h, n) ||
        buf.h.nlmsg_type != RTM_NEWROUTE || buf.h.nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return 0;
    const struct rtmsg *rt = NLMSG_DATA(&buf.h);
    uint32_t table = rt->rtm_table;
    int len = RTM_PAYLOAD(&buf.h);
    for (struct rtattr *a = RTM_RTA(rt); RTA_OK(a, len); a = RTA_NEXT(a, len))
        if (a->rta_type == RTA_TABLE && RTA_PAYLOAD(a) == sizeof table) memcpy(&table, RTA_DATA(a), sizeof table);
    return rt->rtm_type == RTN_UNICAST && table == (unsigned)r->table;
}

int wb_reg_https(const struct wb_req *q, const struct wb_reg_path *p, struct wb_resp *out,
                 char *why, size_t wn, struct wb_delivery *d) {
    memset(d, 0, sizeof *d);
    int64_t start = wb_https_now();
    int total = q->timeout_ms;
    if (start < 0 || !route_live(p, "1.1.1.1", total)) return -1;
    struct wb_route rt = {.mark = p->mark};
    char literal[INET_ADDRSTRLEN];
    int left = wb_https_left(start, total);
    if (!left || wb_https_dns(q, &rt, literal, left, why, wn)) return -1;
    left = wb_https_left(start, total);
    if (!left || !route_live(p, literal, left)) return -1;
    left = wb_https_left(start, total);
    if (!left) return -1;
    struct wb_req bounded = *q;
    bounded.addr = literal;
    bounded.timeout_ms = left;
    return wb_https_tracked(&bounded, &rt, out, why, wn, d);
}
