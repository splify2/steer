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
    static int generated;
    assert(!generated++); /* One local keypair per registration cycle. */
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
    int relay = !strcmp(q->host, "edge-client-api.vercel.app");
    if (*env("TRACE"))
        printf("%s %s%s\n", op, q->host, q->path);
    else
        puts(op);
    if (!strcmp(op, "POST"))
        assert(strstr(q->body, "\"key\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\""));
    if (!strcmp(op, "enable"))
        assert(strstr(q->headers, relay ? "Bearer relay-token\r\n" : "Bearer secret-fixture\r\n"));
    fflush(stdout);
    memset(d, 0, sizeof *d);
    d->sent = 1;
    if (!strcmp(env("HOLD"), op) && (!*env("HOLD_HOST") || !strcmp(env("HOLD_HOST"), q->host)))
        pause();
    const char *body =
        !strcmp(op, "POST")
            ? "{\"result\":{\"id\":\"long-test-id-1234567\",\"token\":\"secret-fixture\",\"config\":{\"peers\":[{"
              "\"public_key\":\"aa\"}],\"interface\":{\"addresses\":{\"v4\":\"10.0.0.2\"}}}}}"
        : !strcmp(op, "enable") ? "{\"warp_enabled\":true}"
                                : "{\"config\":{\"peers\":[{\"public_key\":\"-----BEGIN PUBLIC KEY-----AAAA-----END "
                                  "PUBLIC KEY-----\",\"endpoint\":{\"v4\":\"192.0.2.1:0\"}}]}}";
    if (relay && !strcmp(op, "POST"))
        body = "{\"id\":\"relay-id\",\"token\":\"relay-token\",\"config\":{\"peers\":[{\"public_key\":\"bb\"}],"
               "\"interface\":{\"addresses\":{\"v4\":\"10.0.0.3\"}}}}";
    int status = 200;
    static const char *script;
    if (!script)
        script = env("SCRIPT");
    if (*script) {
        char *end;
        status = strtol(script, &end, 10);
        assert(end != script && (!*end || *end == ','));
        script = *end ? end + 1 : end;
    } else if (!strcmp(env("FAIL"), op))
        status = atoi(env("HTTP"));
    if (status <= 0) {
        d->sent = status == 0 && !*env("UNSENT");
        return -1;
    }
    if (status / 100 != 2)
        body = "secret-response-must-not-leak";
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
    char why[256] = "";
    int rc = wb_provision_until(0, argv[1], argv[2], getenv("SLOT"), atoi(argv[3]), &rt, &r, why, sizeof why, unique,
                                env("ACTIVE_ID"));
    puts(rc ? why : "ok");
    return !!rc;
}
