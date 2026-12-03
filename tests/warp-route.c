/* No socket implementation is linked. A marked request must not fall through to libc DNS. */
#include "httpc.h"
#include "wbhttps.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static int calls, fail;
int http_get_tracked(const struct http_req *q, struct http_resp *r, char *why, size_t n, int *sent) {
    (void)why;
    (void)n;
    assert(q->mark == 123 && !strcmp(q->dev, "slot0") && q->max_redirects < 0);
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
int main(void) {
    struct wb_route rt = {123, "slot0"};
    struct wb_req q = {.host = "api.example", .method = "POST", .path = "/test", .body = "{}", .body_n = 2};
    struct wb_delivery d;
    struct wb_resp r;
    char why[100];
    assert(!wb_https_tracked(&q, &rt, &r, why, sizeof why, &d) && calls == 2 && d.sent);
    wb_resp_free(&r);
    calls = 0;
    fail = 1;
    assert(wb_https_tracked(&q, &rt, &r, why, sizeof why, &d) && calls == 1 && !d.sent);
    puts("PASS bootstrap and POST share mark/device, original TLS name; failed DNS sends no POST");
}
