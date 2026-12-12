/* Actual scan and port cache, with a fake clock and no netlink, DNS or packets. */
#define _GNU_SOURCE
#include "awg.h"
#include "wbconf.h"
#include "wbhttps.h"
#include "wbns.h"
#include "wbping.h"
#include "wbpolicy.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int live, peak, serial_up, serial_down, serial_ports, serial_points, resets, poked;
static int mode; /* 0: serial only, 1: silent, 2: fast, 3: one good pair, 4: torn then good, >=5: country cases */
static int checks, probe_ms, stat_error;
static char checked[55][64];
static unsigned random_calls;
static int live_trace_gets, live_meta_gets;
static const char *live_trace_colo;
static int64_t now = INT64_C(3000000000), started;
static char last[64];
static struct wb_pair steps[WB_MASKS * WB_JUNKS], current, good_pair;
static int steps_n, matrix;
static int pair_is(struct wb_pair a, struct wb_pair b) { return a.mask == b.mask && a.junk == b.junk; }
static int parallel_reply[16];

ssize_t __wrap_getrandom(void *buf, size_t len, unsigned flags) {
    (void)flags;
    assert(len == sizeof(unsigned));
    memcpy(buf, &random_calls, len);
    random_calls += 253; /* visit every pool, then deliberately repeat blocks */
    return len;
}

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
    const char *base = strrchr(conf, '/');
    assert(base && !strncmp(base + 1, dev, strlen(dev)) && !strcmp(base + 1 + strlen(dev), ".conf"));
    observe_pair(conf);
    if (dev[1] != 'p') {
        assert(!live);
        serial_up++;
        set_point(dev, conf);
    } else {
        char ep[64];
        assert(!wb_conf_endpoint(conf, ep, sizeof ep));
        parallel_reply[strtol(dev + 8, NULL, 16)] = mode == 2 || mode >= 4 ||
            (mode == 3 && pair_is(current, good_pair) && strstr(ep, ":854"));
    }
    if (++live > peak) peak = live;
    return 0;
}
int awg_scan_retarget(const char *dev, const char *conf, uint32_t mark, int ns, char *why, size_t n) {
    (void)why;
    (void)n;
    assert(mark == 123 && ns == 42 && live == 1 && dev[1] != 'p' && (poked || dev[1] == 'b'));
    if (dev[1] == 's' && !matrix) assert(now - started == 8000);
    resets++;
    if (dev[1] == 'b') observe_pair(conf);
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
    if (stat_error) return -1;
    *rx = *tx = 0;
    if (dev[1] == 'b')
        *hs = mode == 2 || (mode == 3 && current.mask == 4 && !strcmp(last, "162.159.192.1:500"));
    else if (dev[1] == 'p')
        *hs = parallel_reply[strtol(dev + 8, NULL, 16)];
    else {
        assert(poked && now - started <= 8000);
        /* Answer just before the serial timeout, on the third anchor and the new port. */
        *hs = mode == 2 || mode >= 4 || (mode == 3 && pair_is(current, good_pair) && strstr(last, ":854")) ||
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
    (void)why;
    (void)n;
    if (live_trace_colo) {
        assert(rt && !strcmp(rt->dev, "live-warp") && !strcmp(q->method, "GET"));
        char body[128];
        if (!strcmp(q->path, "/cdn-cgi/trace")) {
            live_trace_gets++;
            snprintf(body, sizeof body, "ip=192.0.2.1\nloc=RU\ncolo=%s\nwarp=on\n", live_trace_colo);
        } else {
            assert(!strcmp(q->path, "/meta"));
            live_meta_gets++;
            strcpy(body, "{\"colo\":{\"iata\":\"FRA\",\"cca2\":\"DE\"}}");
        }
        *r = (struct wb_resp){.status = 200, .body = strdup(body)};
        return 0;
    }
    if (strcmp(q->path, "/cdn-cgi/trace")) return -1;
    if (mode >= 5) {
        assert(checks < 55);
        for (int i = 0; i < checks; i++) assert(strcmp(checked[i], last));
        strcpy(checked[checks], last);
        int foreign = (mode == 5 && checks >= 25) || mode == 7 || (mode == 9 && checks >= 6);
        int unknown = mode == 8 && !checks;
        const char *seen = mode == 7 && checks ? "FI" : "RU";
        char body[128];
        snprintf(body, sizeof body, "ip=192.0.2.1\nloc=%s\ncolo=%s\nwarp=on\n", seen,
                 unknown ? "FRA" : foreign ? "HEL" : "DME");
        *r = (struct wb_resp){.status = 200, .body = strdup(body)};
        checks++;
        if (probe_ms) now += probe_ms < q->timeout_ms ? probe_ms : q->timeout_ms;
    } else
        *r = (struct wb_resp){.status = 200, .body = strdup("ip=192.0.2.1\nloc=DE\ncolo=FRA\nwarp=on\n")};
    return 0;
}
void wb_resp_free(struct wb_resp *r) { free(r->body); }

int main(void) {
    struct wb_pt live_pt = {0}, cached = {0};
    live_trace_colo = "HEL";
    assert(!wb_trace_live("live-warp", &live_pt, NULL, 1, NULL));
    assert(live_trace_gets == 1 && !live_meta_gets && !strcmp(live_pt.cc, "FI") && !strcmp(live_pt.seen, "RU"));
    live_trace_colo = "FRA";
    assert(!wb_trace_live("live-warp", &cached, &live_pt, 1, NULL));
    assert(live_trace_gets == 2 && live_meta_gets == 1 && !strcmp(cached.cc, "DE"));
    assert(!wb_trace_live("live-warp", &(struct wb_pt){0}, &cached, 1, NULL));
    assert(live_trace_gets == 3 && live_meta_gets == 1);
    live_trace_colo = "XYZ";
    live_pt = (struct wb_pt){0};
    assert(!wb_trace_live("live-warp", &live_pt, &cached, 1, NULL));
    assert(live_trace_gets == 4 && live_meta_gets == 2 && !live_pt.cc[0] && !strcmp(live_pt.seen, "RU"));
    live_trace_colo = NULL;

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
    const char exclude[][3] = {"RU"}, only[][3] = {"FI"};
    s.cc = only; s.cc_n = 1; s.xcc = exclude; s.xcc_n = 1;
    s.allow_ru_fallback = 1; s.obfs = matrix = 0;
    s.deadline_ms = 0; mode = 5;
    assert(!wb_scan_profiles(&s, &shape) && checks == 26 && s.rufilt == 25 && !live);
    assert(s.out_n == 1 && s.out[0].cls == WB_GOOD && !strcmp(s.out[0].cc, "FI") && !strcmp(s.out[0].seen, "RU"));
    puts("PASS WARP country: second round finds HEL/seen=RU after 25 rejected DME; no repeat addresses");

    s.cc_n = 0; s.deadline_ms = 0; s.want = 2; mode = 7; checks = 0;
    assert(!wb_scan_profiles(&s, &shape) && checks == 2 && !s.rufilt);
    assert(s.out_n == 2 && !strcmp(s.out[0].seen, "FI") && !strcmp(s.out[1].seen, "RU"));
    puts("PASS WARP country: seen prefers FI only on a quality tie");

    mode = 6; checks = 0; s.deadline_ms = 0;
    assert(!wb_scan_profiles(&s, &shape) && checks == 55 && s.rufilt == 55 && !live);
    assert(s.out_n && s.out[0].cls == WB_RU_FALLBACK && strstr(s.why, WB_COUNTRY_RESERVE_MSG));
    mode = 8; checks = 0; s.deadline_ms = 0;
    assert(!wb_scan_profiles(&s, &shape) && checks == 55 && s.out_n && s.out[0].cls == WB_RU_FALLBACK);
    s.xcc_n = 0;
    mode = 5; checks = 0; s.deadline_ms = 0;
    assert(!wb_scan_profiles(&s, &shape) && checks == 27 && !strcmp(s.out[0].cc, "FI"));
    mode = 6; checks = 0; s.deadline_ms = 0;
    assert(!wb_scan_profiles(&s, &shape) && checks == 55 && s.out[0].cls == WB_RU_FALLBACK);
    s.cc = exclude; s.cc_n = 1; checks = 0; s.deadline_ms = 0;
    assert(!wb_scan_profiles(&s, &shape) && checks == 2 && s.out[0].cls == WB_GOOD);
    s.cc = only; s.xcc_n = 1;
    mode = 6; checks = 0; s.deadline_ms = 0; s.cc_n = 1;
    assert(wb_scan_profiles(&s, &shape) && checks == 55 && !s.out_n && s.rufilt == 55);
    s.cc_n = 0;
    puts("PASS WARP country: foreign first, RU reserve with unknown colo, explicit allowlist");

    s.allow_ru_fallback = 0; checks = 0; probe_ms = 300; begin = now;
    s.deadline_ms = now + 13000;
    assert(wb_scan_profiles(&s, &shape) && !s.out_n && s.rufilt == checks && checks > 25 && checks < 55);
    assert(now - begin <= 13000 && !live && strstr(s.why, "не проходит фильтр стран колоний"));
    puts("PASS WARP country: hard exclusion stays closed; additional rounds stop at the job deadline");
    mode = 9; checks = 0; s.quick = 1; s.want = 1; begin = now;
    s.attempt_ms = now + 1000;
    s.deadline_ms = now + 13000;
    assert(!wb_scan_run(&s) && checks == 7 && s.rufilt == 6 && !strcmp(s.out[0].colo, "HEL"));
    assert(now - begin > 1000 && now - begin <= 13000 && !live && !wb_ports_reset(tmp));
    puts("PASS WARP country: working quick profile spends remaining budget on more addresses, not masks");
    wb_scan_free(&s);

    /* Proof uses fresh devices, not the cached port list or HTTPS/geo. */
    char long_dir[512];
    strcpy(long_dir, tmp);
    while (strlen(long_dir) < 502) strcat(long_dir, "/.");
    s.dir = long_dir;
    s.attempt_ms = 0;
    s.deadline_ms = now + 6500;
    mode = 2;
    assert(!wb_scan_reg_proof(&s, "192.0.2.1", 500) && !live && access(cache, F_OK) < 0);
    mode = 1;
    begin = now;
    assert(wb_scan_reg_proof(&s, "192.0.2.1", 500) == 1 && !live && now - begin == 6500);
    /* При ошибке чтения netlink рукопожатие могло состояться. */
    s.deadline_ms = now + 12000;
    mode = 2;
    stat_error = 1;
    assert(wb_scan_reg_proof(&s, "192.0.2.1", 500) == -1 && !live);
    /* На известной точке отвечает только на эхо к концу обычного окна AWG. */
    stat_error = mode = 0;
    s.deadline_ms = now + 15000;
    assert(!wb_scan_reg_proof(&s, "8.6.112.1", 987) && !live);
    puts("PASS WARP registration AWG proof: fresh handshake, silent key and bounded cleanup");
    char dev[16];
    unsigned next = 0;
    steps_n = 0;
    s.obfs = matrix = 1;
    mode = 3;
    s.deadline_ms = now + 60000;
    assert(!wb_scan_boot(&s, dev, &next) && live == 1 && next == 17);
    assert(steps_n == 2 && steps[0].mask == 0 && steps[1].mask == 4);
    awg_scan_down(dev, s.ns);
    mode = 2;
    assert(!wb_scan_boot(&s, dev, &next) && live == 1 && next == 18 && !strcmp(last, "188.114.97.1:500"));
    awg_scan_down(dev, s.ns);
    mode = 1;
    matrix = s.obfs = 0;
    next = 0;
    s.deadline_ms = now + 3100;
    assert(wb_scan_boot(&s, dev, &next) && !live && now == s.deadline_ms);
    s.deadline_ms = now + 50000;
    assert(wb_scan_boot(&s, dev, &next) && !live && serial_up == serial_down);
    puts("PASS WARP bootstrap: порты, адреса, I1, следующий путь, таймаут и снятие устройства");
    assert(!rmdir(tmp));
}
