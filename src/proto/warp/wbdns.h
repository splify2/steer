/* Internal shared DoH bootstrap; no change to the wb_https/net1 ABI. */
#ifndef STEER_WBDNS_H
#define STEER_WBDNS_H
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "wbhttps.h"
#include "wbjson.h"

static inline int64_t wb_https_now(void) {
    struct timespec t;
    return clock_gettime(CLOCK_BOOTTIME, &t) ? -1 : (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static inline int wb_https_left(int64_t start, int total) {
    int64_t now = wb_https_now();
    return now < start || now - start >= total ? 0 : total - (int)(now - start);
}

static inline int wb_https_dns(const struct wb_req *q, const struct wb_route *rt, char literal[INET_ADDRSTRLEN],
                               int total, char *why, size_t wn) {
    /* DNS and API use the same enforced socket path. The bootstrap has a
     * literal address, TLS/SNI validation, no redirects and no recursion. */
    if (strlen(q->host) > 253 || !*q->host ||
        strspn(q->host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") != strlen(q->host))
        return -1;
    char path[300];
    snprintf(path, sizeof path, "/dns-query?name=%s&type=A", q->host);
    struct wb_req dns = {.host = "cloudflare-dns.com",
                         .addr = "1.1.1.1",
                         .method = "GET",
                         .path = path,
                         .headers = "Accept: application/dns-json\r\n",
                         .timeout_ms = total < 2500 ? total : 2500};
    struct wb_resp ans;
    char status[16];
    int found = 0;
    if (wb_https_tracked(&dns, rt, &ans, why, wn, NULL))
        return -1;
    if (ans.status == 200 && ans.body && ans.body_n <= 65536 &&
        !wb_json_get(ans.body, "Status", status, sizeof status) && !strcmp(status, "0")) {
        for (int i = 0; i < 32 && !found; i++) {
            char k[48], type[12];
            struct in_addr ip;
            snprintf(k, sizeof k, "Answer.%d.type", i);
            if (wb_json_get(ans.body, k, type, sizeof type))
                break;
            if (strcmp(type, "1"))
                continue;
            snprintf(k, sizeof k, "Answer.%d.data", i);
            found = !wb_json_get(ans.body, k, literal, INET_ADDRSTRLEN) && inet_pton(AF_INET, literal, &ip) == 1;
        }
    }
    wb_resp_free(&ans);
    if (!found) {
        if (why && wn)
            snprintf(why, wn, "underlay DNS unavailable");
        return -1;
    }
    return 0;
}
#endif
