/* Link-time provider and clock: no DNS/TLS/socket implementation in this executable. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "wbreg.h"
#include "wbhttps.h"
#include "wbbudget.h"
#include "wbx509.h"
static const char *env(const char *k) { return getenv(k) ?: ""; }
int __wrap_wb_clock_read(struct wb_clock *c) {
    memset(c, 0, sizeof *c);
    memset(c->boot, *env("BOOT") ?: '1', 36);
    c->up = atoll(env("UP"));
    return 0;
}
int xc_x25519_keypair(unsigned char a[32], unsigned char b[32]) {
    memset(a, 1, 32);
    memset(b, 2, 32);
    return 0;
}
int sc_p256_public(const unsigned char a[32], unsigned char b[65]) {
    memset(b, a[0], 65);
    return 0;
}
int sc_p256_keygen(unsigned char a[32], unsigned char b[65]) {
    memset(a, 3, 32);
    return sc_p256_public(a, b);
}
size_t wb_p256_spki(const unsigned char a[65], unsigned char b[91]) {
    memset(b, a[0], 91);
    return 91;
}
int wb_https_tracked(const struct wb_req *q, const struct wb_route *rt, struct wb_resp *res, char *why, size_t wn,
                     struct wb_delivery *d) {
    (void)why;
    (void)wn;
    assert(rt && rt->mark == 777);
    const char *op = !strcmp(q->method, "POST")   ? "POST"
                     : !strcmp(q->method, "GET")  ? "external"
                     : strstr(q->body, "enabled") ? "enable"
                                                  : "enroll";
    puts(op);
    fflush(stdout);
    memset(d, 0, sizeof *d);
    d->sent = 1;
    if (!strcmp(env("HOLD"), op))
        pause();
    const char *body =
        !strcmp(op, "POST")
            ? "{\"result\":{\"id\":\"long-test-id-1234567\",\"token\":\"secret-fixture\",\"config\":{\"peers\":[{"
              "\"public_key\":\"aa\"}],\"interface\":{\"addresses\":{\"v4\":\"10.0.0.2\"}}}}}"
        : !strcmp(op, "enable") ? "{\"warp_enabled\":true}"
                                : "{\"config\":{\"peers\":[{\"public_key\":\"-----BEGIN PUBLIC KEY-----AAAA-----END "
                                  "PUBLIC KEY-----\",\"endpoint\":{\"v4\":\"192.0.2.1:0\"}}]}}";
    int status = 200;
    if (!strcmp(env("FAIL"), op)) {
        status = atoi(env("HTTP"));
        if (status == 0) {
            d->sent = !*env("UNSENT");
            return -1;
        }
        body = "secret-response-must-not-leak";
    }
    d->status = res->status = status;
    snprintf(d->retry_after, sizeof d->retry_after, "%s", env("RETRY"));
    res->body = strdup(body);
    res->body_n = strlen(body);
    return 0;
}
void wb_resp_free(struct wb_resp *r) { free(r->body); }
static int unique(const void *id, const char *path, const struct wb_reg *r) {
    (void)path;
    return strcmp(id, r->id) != 0;
}
int main(int argc, char **argv) {
    if (argc != 4)
        return 2;
    struct wb_reg r;
    struct wb_route rt = {.mark = 777};
    char why[128] = "";
    int rc = wb_provision_until(0, argv[1], argv[2], getenv("SLOT"), atoi(argv[3]), &rt, &r, why, sizeof why, unique,
                                env("ACTIVE_ID"));
    puts(rc ? why : "ok");
    return !!rc;
}
