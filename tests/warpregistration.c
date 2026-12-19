/* Link-time provider and clock: no DNS/TLS/socket implementation in this executable. */
#define _GNU_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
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
static int late, proved;
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t id, struct timespec *t) {
    int rc = __real_clock_gettime(id, t);
    if (!rc && late && id == CLOCK_BOOTTIME) t->tv_sec += 121;
    return rc;
}
static int generated;
int xc_x25519_keypair(unsigned char a[32], unsigned char b[32]) {
    assert(*env("PLAN") || !generated);
    memset(a, 1 + generated, 32);
    memset(b, 2 + generated++, 32);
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
static int up, openings;
static _Atomic int cancel;
static int boot_next(void *arg, const struct wb_reg *boot, int64_t deadline, struct wb_route *rt) {
    assert(arg && deadline > 0 && !up);
    unsigned char key[32], peer[32];
    assert(wb_b64_decode(boot->priv, key, sizeof key) == 32);
    assert(wb_b64_decode(boot->peer_pub, peer, sizeof peer) == 32);
    if (atoi(env("OWN"))) {
        assert(!strcmp(boot->v4, "192.0.2.9"));
        for (size_t i = 0; i < 32; i++) assert(key[i] == 7 && peer[i] == 8);
    } else {
        assert(!strcmp(boot->v4, "172.16.0.3") && !strcmp(boot->peer_pub, "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="));
    }
    if (++openings > 2) return -1;
    up = 1;
    *rt = (struct wb_route){.dev = "boot0"};
    return 0;
}
static void boot_close(void *arg) {
    assert(arg && up);
    up = 0;
    puts("down");
}
int wb_https_tracked(const struct wb_req *q, const struct wb_route *rt, struct wb_resp *res, char *why, size_t wn,
                     struct wb_delivery *d) {
    (void)why;
    (void)wn;
    assert(rt && (*env("PLAN") || rt->mark == 777));
    if (up) {
        assert(rt->dev && !strcmp(rt->dev, "boot0") && !rt->mark);
        assert(strcmp(q->host, "santa-atmo.ru"));
        printf("via bootstrap ");
        if (*env("CANCEL_GET")) cancel = 1;
        if (!strcmp(q->method, "POST")) assert(strstr(q->body, "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="));
    }
    const char *op = up && !strcmp(q->method, "GET") ? "GET" : !strcmp(q->method, "POST")   ? "POST"
                     : !strcmp(q->method, "GET")  ? "external"
                     : strstr(q->body, "enabled") ? "enable"
                                                  : "enroll";
    int relay = !strcmp(q->host, "edge-client-api.vercel.app");
    if (*env("TRACE"))
        printf("%s %s%s\n", op, q->host, q->path);
    else
        puts(op);
    if (!strcmp(op, "POST") && !*env("PLAN"))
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
    if (!strcmp(op, "POST") && *env("POST_BODY")) body = env("POST_BODY");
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
    if (status == 401 && *env("BODY_401")) body = env("BODY_401");
    d->status = res->status = status;
    snprintf(d->retry_after, sizeof d->retry_after, "%s",
             relay && *env("RELAY_RETRY") ? env("RELAY_RETRY") : env("RETRY"));
    res->body = strdup(body);
    res->body_n = strlen(body);
    return 0;
}
int wb_reg_https(const struct wb_req *q, const struct wb_reg_path *p, struct wb_resp *out,
                 char *why, size_t wn, struct wb_delivery *d) {
    assert(q->timeout_ms > 0 && q->timeout_ms <= 6000);
    assert((!strcmp(p->name, "direct") && p->mark == 0 && !p->table && !p->queue) ||
           (!strcmp(p->name, "finka") && p->mark == 0x100000 && p->table == 201 && !p->queue) ||
           (!strcmp(p->name, "recheck") && p->mark == 0x201000 && !p->table && p->queue == 4301));
    printf("via %s ", p->name);
    struct wb_route rt = {.mark = p->mark};
    return wb_https_tracked(q, &rt, out, why, wn, d);
}
static int verify(void *arg, const struct wb_reg *r, int64_t deadline) {
    assert(deadline > 0 && !up);
    char pending[1024];
    snprintf(pending, sizeof pending, "%s.pending", (const char *)arg);
    assert(strcmp(r->verified, "1"));
    if (*r->via) assert(wb_reg_matches_disk(pending, r));
    printf("proof %s %s keygen=%d\n", !strcmp(r->via, WB_BOOT_VIA) ? "bootstrap" : *r->via ? r->via : "legacy", wb_reg_api_host(r->api) ?: "none", generated);
    fflush(stdout);
    if (!strcmp(env("HOLD"), "proof")) pause();
    proved = 1;
    late = !!*env("LATE_PROOF");
    const char *rejected = env("REJECT");
    return !strcmp(rejected, "all") || !strcmp(rejected, *r->via ? r->via : "legacy");
}
void wb_resp_free(struct wb_resp *r) { free(r->body); }
static int unique(const void *id, const char *path, const struct wb_reg *r) {
    if (*env("BUSY_BOOT") && strstr(path, "/bootstrap.reg")) return 0;
    if (proved && *env("ACTIVE_DURING_PROOF")) return 0;
    return !*(const char *)id || strcmp(id, r->id) != 0;
}
int main(int argc, char **argv) {
    if (argc != 4)
        return 2;
    struct wb_reg r;
    struct wb_route rt = {.mark = 777};
    char why[256] = "";
    struct wb_reg_path direct = {.name = "direct"}, finka = {.name = "finka", .mark = 0x100000, .table = 201},
                       recheck = {.name = "recheck", .mark = 0x201000, .queue = 4301};
    struct wb_reg_path routes[] = {direct, finka, recheck};
    if (!strcmp(env("PLAN"), "preferred")) { routes[0] = finka; routes[1] = direct; }
    struct wb_reg_plan plan = {.paths = routes, .n = sizeof routes / sizeof *routes, .verify = verify, .arg = argv[2],
                               .verify_cached = !!*env("RECHECK_CACHE")};
    char boot_path[1024];
    if (*env("TUNNEL")) {
        snprintf(boot_path, sizeof boot_path, "%s/bootstrap.reg", argv[1]);
        plan.boot_path = boot_path;
        plan.owner_stop = &cancel;
        plan.boot_next = boot_next;
        plan.boot_close = boot_close;
    }
    int rc = wb_provision_until(*env("EXPIRED") ? 1 : 0, argv[1], argv[2], getenv("SLOT"), atoi(argv[3]), &rt, &r, why, sizeof why, unique,
                                env("ACTIVE_ID"), *env("PLAN") ? &plan : NULL);
    assert(!up);
    puts(rc ? why : "ok");
    return !!rc;
}
