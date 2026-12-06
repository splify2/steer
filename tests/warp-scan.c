/* Actual scan and port cache, with a fake clock and no netlink, DNS or packets. */
#define _GNU_SOURCE
#include "awg.h"
#include "wbconf.h"
#include "wbhttps.h"
#include "wbns.h"
#include "wbping.h"
#include "wbscan.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int live, peak, serial_up, serial_down, serial_ports, serial_points, resets, poked;
static int mode; /* 0: serial only, 1: silent, 2: fast, 3: one good pair, 4: torn then good */
static int64_t now = INT64_C(3000000000), started;
static char last[64];
static struct wb_pair steps[WB_MASKS * WB_JUNKS], current, good_pair;
static int steps_n, matrix;
static int pair_is(struct wb_pair a, struct wb_pair b) { return a.mask == b.mask && a.junk == b.junk; }
static int parallel_reply[16];

int __wrap_clock_gettime(clockid_t id, struct timespec *t) {
    assert(id == CLOCK_BOOTTIME);
    *t = (struct timespec){now / 1000, now % 1000 * 1000000};
    return 0;
}
int __wrap_nanosleep(const struct timespec *t, struct timespec *left) {
    (void)left;
    now += t->tv_sec * 1000 + t->tv_nsec / 1000000;
    return 0;
}
static void set_point(const char *dev, const char *conf) {
    assert(!wb_conf_endpoint(conf, last, sizeof last));
    if (dev[1] == 's') serial_ports++;
    if (dev[1] == 'v') serial_points++;
    started = now;
    poked = 0;
}
static void observe_pair(const char *conf) {
    if (!matrix) return;
    assert(!wb_conf_pair(conf, &current));
    if (!steps_n || !pair_is(current, steps[steps_n - 1])) {
        assert(steps_n < WB_MASKS * WB_JUNKS);
        steps[steps_n++] = current;
    }
}
int awg_scan_up(const char *dev, const char *conf, uint32_t mark, const char *over, int ns, char *why, size_t n) {
    (void)why;
    (void)n;
    assert(mark == 123 && ns == 42 && !strcmp(over, "underlay"));
    observe_pair(conf);
    if (dev[1] != 'p') {
        assert(!live);
        serial_up++;
        set_point(dev, conf);
    } else {
        char ep[64];
        assert(!wb_conf_endpoint(conf, ep, sizeof ep));
        parallel_reply[strtol(dev + 8, NULL, 16)] = mode == 2 || mode == 4 ||
            (mode == 3 && pair_is(current, good_pair) && strstr(ep, ":854"));
    }
    if (++live > peak) peak = live;
    return 0;
}
int awg_scan_retarget(const char *dev, const char *conf, uint32_t mark, int ns, char *why, size_t n) {
    (void)why;
    (void)n;
    assert(mark == 123 && ns == 42 && live == 1 && dev[1] != 'p' && poked);
    if (dev[1] == 's' && !matrix) assert(now - started == 8000);
    resets++;
    set_point(dev, conf);
    return 0;
}
void awg_scan_down(const char *dev, int ns) {
    assert(ns == 42 && live > 0);
    if (dev[1] != 'p') {
        assert(live == 1);
        serial_down++;
    }
    live--;
}
int awg_scan_stat(const char *dev, int ns, int64_t *hs, uint64_t *rx, uint64_t *tx) {
    assert(ns == 42 && live);
    *rx = *tx = 0;
    if (dev[1] == 'p')
        *hs = parallel_reply[strtol(dev + 8, NULL, 16)];
    else {
        assert(poked && now - started <= 8000);
        /* Answer just before the serial timeout, on the third anchor and the new port. */
        *hs = mode == 2 || mode == 4 || (mode == 3 && pair_is(current, good_pair) && strstr(last, ":854")) ||
            (!mode && now - started >= 7750 &&
                             !strcmp(last, dev[1] == 's' ? "8.6.112.1:987" : "162.159.195.1:987"));
    }
    return 0;
}
int wb_ns_enter(int ns, int *old) {
    assert(ns == 42);
    *old = 43;
    return 0;
}
void wb_ns_leave(int old) { assert(old == 43); }
int wb_ping_burst(const char *ip, int count, int step, int wait, struct wb_ping *pg) {
    (void)step;
    (void)wait;
    assert(!strcmp(ip, "1.1.1.1") && live == 1);
    if (count == 1) poked = 1;
    *pg = (struct wb_ping){.got = count, .rtt = 12, .torn = mode == 4 && !pair_is(current, good_pair)};
    return 0;
}
int wb_https(const struct wb_req *q, const struct wb_route *rt, struct wb_resp *r, char *why, size_t n) {
    (void)rt;
    (void)why;
    (void)n;
    if (strcmp(q->path, "/cdn-cgi/trace")) return -1;
    *r = (struct wb_resp){.status = 200, .body = strdup("ip=192.0.2.1\nloc=DE\ncolo=FRA\nwarp=on\n")};
    return 0;
}
void wb_resp_free(struct wb_resp *r) { free(r->body); }

int main(void) {
    char tmp[] = "/tmp/warp-scan-XXXXXX", cache[100];
    assert(mkdtemp(tmp));
    snprintf(cache, sizeof cache, "%s/warp-ports", tmp);
    const struct wb_reg reg = {.priv = "test", .peer_pub = "peer", .v4 = "192.0.2.1"};
    struct wb_scan s = {.dir = tmp, .fwmark = 123, .over = "underlay", .reg = &reg, .ns = 42, .want = 1};
    assert(!wb_scan_run(&s) && s.out_n == 1 && s.out[0].port == 987 && !strcmp(s.out[0].ip, "162.159.195.1"));
    assert(!live && peak == 16 && serial_up == 2 && serial_down == 2 && serial_ports == 15 &&
           serial_points == 3 && resets == 16);
    FILE *f = fopen(cache, "r");
    unsigned port, extra;
    assert(f && fscanf(f, "%u %u", &port, &extra) == 1 && port == 987 && !fclose(f));
    assert(!unlink(cache));
    mode = 1;
    assert(wb_scan_run(&s) == -1 && strstr(s.why, "ни один порт") && !live && access(cache, F_OK) < 0);
    assert(serial_up == 3 && serial_down == 3 && serial_ports == 30);
    mode = 2;
    assert(!wb_scan_run(&s) && s.out[0].port == 2408 && serial_ports == 30 && !live);
    wb_scan_free(&s);
    assert(!wb_ports_reset(tmp) && !wb_ports_reset(tmp));
    puts("PASS WARP scan: fast path, one interface per serial pass, peer reset, 8 s, port 987 and all silent");

    f = fopen(cache, "w");
    assert(f && fputs("853\n", f) >= 0 && !fclose(f));
    assert(!wb_ports_reset(tmp) && access(cache, F_OK) < 0);
    s.obfs = matrix = 1;
    mode = 3;
    struct wb_pair first = {4, 1};
    struct wb_shape shape = {.pair = first};
    good_pair = (struct wb_pair){0, 2}; /* next row, after wrapping masks in the current row */
    assert(!wb_scan_profiles(&s, &shape) && pair_is(shape.pair, good_pair) && s.out[0].port == 854);
    assert(!live && steps_n == 9);
    for (int i = 0; i < steps_n; i++)
        assert(pair_is(steps[i], (struct wb_pair){(4 + i % WB_MASKS) % WB_MASKS, 1 + i / WB_MASKS}));
    f = fopen(cache, "r");
    assert(f && fscanf(f, "%u %u", &port, &extra) == 1 && port == 854 && !fclose(f));
    puts("PASS WARP profiles: silence rotates masks and J sets from the saved pair, discovers backup port, saves fresh cache");

    steps_n = 0;
    mode = 4;
    s.deadline_ms = 0;
    good_pair = (struct wb_pair){1, 0};
    shape.pair = (struct wb_pair){0, 0};
    assert(!wb_scan_profiles(&s, &shape) && steps_n == 2 && s.torn && pair_is(shape.pair, good_pair));
    assert(!live && !wb_ports_reset(tmp));
    puts("PASS WARP profiles: torn traffic still advances to the next mask");

    steps_n = 0;
    mode = 1;
    s.deadline_ms = 0;
    shape.pair = (struct wb_pair){0, 0};
    int64_t begin = now;
    assert(wb_scan_profiles(&s, &shape) && steps_n == WB_MASKS * WB_JUNKS && !live);
    assert(now - begin <= 285000 && access(cache, F_OK) < 0);
    steps_n = 0;
    begin = now;
    s.deadline_ms = now + 12000;
    assert(wb_scan_profiles(&s, &shape) && now - begin <= 12000 && steps_n < WB_MASKS * WB_JUNKS && !live);
    puts("PASS WARP profiles: all 18 pairs on silence, overall and caller deadlines, no dead-port cache");
    wb_scan_free(&s);
    assert(!rmdir(tmp));
}
