/* Один ответ VLESS, разные границы чтения. Время и транспорт локальны:
 * poll доводит часы до следующего куска или до конца запрошенного ожидания. */
#include <assert.h>
#include <stdlib.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "client.h"

/* Событие: время от запроса и сколько байт ответа доступно к этому времени.
 * Последнее поле -1 означает конец потока. */
struct event { int at, end; };
static const struct event *events;
static int ms, start, part, opens, closes, live;
static unsigned char response[64] = {0, 2, 0x0a, 0, 'H'};
static int vision, transport_error, fail_after;
static int parses, fallback;

int __real_vless_uuid_parse(const char *, unsigned char [16]);
int __wrap_vless_uuid_parse(const char *s, unsigned char uuid[16]) {
    parses++;
    return __real_vless_uuid_parse(s, uuid);
}

int __wrap_clock_gettime(clockid_t clk, struct timespec *ts) {
    assert(clk == CLOCK_MONOTONIC);
    ts->tv_sec = ms / 1000;
    ts->tv_nsec = (ms % 1000) * 1000000L;
    return 0;
}

int __wrap_poll(struct pollfd *p, nfds_t n, int timeout) {
    assert(live && n == 1 && p->fd == 42 && timeout > 0);
    int next = start + events[part].at;
    if (ms + timeout >= next) {
        if (ms < next) ms = next;
        p->revents = POLLIN;
        return 1;
    }
    ms += timeout;
    p->revents = 0;
    return 0;
}

/* With fortified glibc the call may pass through __poll_chk rather than poll.
 * Both paths must drive the same clock, including in sanitizer builds. */
int __wrap___poll_chk(struct pollfd *p, nfds_t n, int timeout, size_t bytes) {
    assert(n <= bytes / sizeof(*p));
    return __wrap_poll(p, n, timeout);
}

int transport_open(struct transport *t, const struct tr_node *node, int timeout) {
    (void)node;
    assert(!live && timeout > 0);
    if (transport_error && fail_after-- == 0) return transport_error;
    live = 1;
    opens++;
    parses = 0;
    part = 0;
    t->link.fd = 42;
    return 0;
}
int transport_write(struct transport *t, const unsigned char *b, size_t len) {
    (void)t;
    assert(live && len > 26 && b[0] == 0);
    /* Один разбор UUID, одна запись. Заголовок остаётся снаружи Vision. */
    assert(parses == 1);
    assert((b[17] != 0) == vision);
    size_t off = 26u + b[17];
    assert(off < len && b[off - 8] == 1);
    int domain = fallback && opens == 2;
    if (domain) {
        size_t addr = off - 5;
        assert(b[addr] == 2 && b[addr + 1] == 12);
        assert(!memcmp(b + addr + 2, "test.invalid", 12));
        off = addr + 14;
    }
    size_t http_n = len - off;
    if (b[17]) {
        assert(http_n > 21 && !memcmp(b + off, b + 1, 16) && b[off + 16] == 1);
        http_n = 256u * b[off + 17] + b[off + 18];
        size_t pad = 256u * b[off + 19] + b[off + 20];
        off += 21;
        assert(off + http_n + pad == len);
    }
    static const char get[] = "GET / HTTP/1.1\r\nHost: ";
    static const char get204[] = "GET /generate_204 HTTP/1.1\r\nHost: test.invalid\r\n";
    if (domain) assert(http_n >= sizeof get204 && !memcmp(b + off, get204, sizeof get204 - 1));
    else assert(http_n >= sizeof get && !memcmp(b + off, get, sizeof get - 1));
    assert(!memcmp(b + off + http_n - 4, "\r\n\r\n", 4));
    start = ms;
    return 0;
}
int transport_read(struct transport *t, unsigned char *b, size_t cap, size_t *got) {
    (void)t;
    assert(live && cap >= sizeof(response));
    *got = 0;
    if (fallback && opens == 1) return TR_ECLOSED;
    if (ms < start + events[part].at) return 0;
    if (events[part].end < 0) return TR_ECLOSED;
    int offset = part ? events[part - 1].end : 0;
    *got = (size_t)(events[part].end - offset);
    memcpy(b, response + offset, *got);
    part++;
    return 0;
}
int transport_has_data(const struct transport *t) { (void)t; return 0; }
void transport_close(struct transport *t) {
    (void)t;
    assert(live);
    live = 0;
    closes++;
}
const char *transport_strerror(int rc) { (void)rc; return "transport"; }

static int run(const char *name, const struct event *seq, int expected, int attempts, int elapsed) {
    struct vless_node node = {.uuid = "00000000-0000-4000-8000-000000000001"};
    if (vision) strcpy(node.flow, "xtls-rprx-vision");
    int ttfb;
    char why[128];
    ms = opens = closes = 0;
    events = seq;
    int rc = vless_probe_timed(&node, 1, why, sizeof(why), NULL, &ttfb, NULL);
    printf("%s: rc=%d ttfb=%d elapsed=%d opens=%d closes=%d\n",
           name, rc, ttfb, ms, opens, closes);
    return rc != expected || ttfb != 73 || ms != elapsed ||
           opens != attempts || closes != opens || live;
}

static int cancel_at_200(void *arg) { return ms - *(int *)arg >= 200; }

int main(void) {
    unsetenv("STEER_VLESS_PROBE_204");
    const struct event whole[] = {{73, 5}, {73, -1}};
    const struct event split[] = {{73, 1}, {300, 3}, {600, 5}, {600, -1}};
    const struct event header_only[] = {{73, 4}, {300, -1}};
    const struct event delayed_payload[] = {{73, 4}, {880, 5}, {880, -1}};
    const struct event eof[] = {{73, 1}, {300, -1}};
    /* Последний кусок позже срока от запроса, но раньше срока от первого байта. */
    const struct event late[] = {{73, 1}, {1020, 5}, {1020, -1}};
    int fail = run("whole", whole, 0, 1, 73);
    fail |= run("split", split, 0, 1, 600);
    /* Штатная повторная цель получает собственное соединение и бюджет. */
    fail |= run("header only", header_only, TR_ECLOSED, 2, 600);
    fail |= run("delayed payload", delayed_payload, 0, 1, 880);
    fail |= run("eof", eof, TR_ECLOSED, 2, 600);
    fail |= run("timeout", late, TR_EIO, 2, 2000);
    /* VLESS header, first Vision frame (UUID + CONTINUE, zero data, two
     * padding bytes), then an END frame carrying one actual byte. */
    const unsigned char framed[] = {0,0, 0,0,0,0,0,0,0x40,0,0x80,0,0,0,0,0,0,1,
                                    0,0,0,0,2,0,0, 1,0,1,0,0,'H'};
    memcpy(response, framed, sizeof framed);
    vision = 1;
    const struct event padded[] = {{73, 25}, {870, sizeof framed}, {870, -1}};
    const struct event padding_only[] = {{73, 25}, {400, -1}};
    fail |= run("Vision padding then payload", padded, 0, 1, 870);
    fail |= run("Vision padding only", padding_only, TR_ECLOSED, 2, 800);
    vision = 0;
    char why[160];
    struct vless_node node = {.uuid = "00000000-0000-4000-8000-000000000001"};
    const struct event silent[] = {{2000, -1}};
    events = silent;
    assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == 1);
    int t0 = ms, opened = opens;
    (void)vless_probe_health(&node, 1, why, sizeof why, cancel_at_200, &t0);
    assert(ms - t0 == 200 && opens == opened + 1 && closes == opens);
    events = header_only;
    memcpy(response, (unsigned char[]){0, 2, 0x0a, 0, 'H'}, 5);
    assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == 1);
    events = whole;
    assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == 0);
    const struct event slow_target[] = {{6000, 5}, {6000, -1}};
    events = slow_target;
    t0 = ms;
    assert(vless_probe_recover(&node, why, sizeof why) == 0 && ms - t0 == 6000);
    t0 = ms;
    assert(vless_probe_health(&node, 8, why, sizeof why, NULL, NULL) == 0 && ms - t0 == 6000);
    events = whole;
    response[0] = 'H';
    assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == VLESS_PROBE_REFUSED);
    assert(vless_probe_timed(&node, 1, why, sizeof why, NULL, NULL, NULL) == VLESS_CONN_EREJECTED);

    const int refused[] = {TR_EREFUSED, TLS13_ECLOSED, TR_ECLOSED};
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        transport_error = refused[i];
        fail_after = 0;
        t0 = ms; opened = opens;
        assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == VLESS_PROBE_REFUSED);
        assert(ms == t0 && opens == opened && fail_after == -1);
    }
    const int uncertain[] = {TR_ECONNECT, TR_EDNS, TLS13_ETIMEOUT, TLS13_EHS_TIMEOUT, TLS13_EIO};
    for (size_t i = 0; i < sizeof uncertain / sizeof *uncertain; i++) {
        transport_error = uncertain[i];
        fail_after = 0;
        assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == uncertain[i]);
    }
    events = header_only;
    response[0] = 0;
    transport_error = TR_EREFUSED;
    fail_after = 1;
    assert(vless_probe_health(&node, 1, why, sizeof why, NULL, NULL) == 1);
    puts("health: явный отказ до цели, отдельно от таймаутов и EOF после запроса — OK");
    transport_error = 0;
    setenv("STEER_VLESS_PROBE_204", "test.invalid", 1);
    fallback = 1;
    const char status[] = "HTTP/1.1 204 No Content\r\n";
    memset(response, 0, sizeof response);
    memcpy(response + 2, status, sizeof status - 1);
    const struct event chunks[] = {{73, 3}, {90, 14}, {100, 26}, {170, 27}, {180, -1}};
    fail |= run("domain 204 split", chunks, 0, 2, 170);
    memcpy(response + 11, "403", 3);
    fail |= run("domain 403", chunks, TR_EIO, 2, 170);
    memcpy(response + 11, "302", 3);
    fail |= run("domain redirect", chunks, TR_EIO, 2, 170);
    const struct event truncated[] = {{73, 18}, {80, -1}};
    fail |= run("truncated status", truncated, TR_ECLOSED, 2, 80);
    vision = 1;
    memcpy(response, framed, 25);
    memcpy(response + 25, (unsigned char[]){0,0,8,0,0}, 5);
    memcpy(response + 30, status, 8);
    memcpy(response + 38, (unsigned char[]){1,0,17,0,0}, 5);
    memcpy(response + 43, status + 8, 17);
    const struct event frames[] = {{73, 25}, {113, 46}, {160, 60}, {190, -1}};
    fail |= run("domain 204 across Vision frames", frames, 0, 2, 160);
    vision = 0;
    events = silent;
    int miss = 0;
    opens = closes = 0;
    setenv("STEER_VLESS_PROBE_204", "test.invalid\r\nX: y", 1);
    assert(vless_probe_timed(&node, 1, why, sizeof why, NULL, NULL, &miss) != 0);
    assert(miss && opens == 1 && closes == 1);
    unsetenv("STEER_VLESS_PROBE_204");
    return fail;
}
