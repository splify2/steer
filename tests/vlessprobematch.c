/* Один ответ VLESS, разные границы чтения. Время и транспорт локальны:
 * poll доводит часы до следующего куска или до конца запрошенного ожидания. */
#include <assert.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "client.h"

/* Событие: время от запроса и сколько байт ответа доступно к этому времени.
 * Последнее поле -1 означает конец потока. */
struct event { int at, end; };
static const struct event *events;
static const struct event *retry_events;
static int ms, start, part, opens, closes, live;
static unsigned char response[64] = {0, 2, 0x0a, 0, 'H'};
static int vision;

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
    assert(!live && timeout == 1);
    live = 1;
    opens++;
    if (opens == 2 && retry_events) events = retry_events;
    part = 0;
    t->link.fd = 42;
    return 0;
}
int transport_write(struct transport *t, const unsigned char *b, size_t len) {
    (void)t;
    assert(live && len > 26 && b[0] == 0);
    start = ms;
    return 0;
}
int transport_read(struct transport *t, unsigned char *b, size_t cap, size_t *got) {
    (void)t;
    assert(live && cap >= sizeof(response));
    *got = 0;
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
    int rc = vless_probe_timed(&node, 1, why, sizeof(why), NULL, &ttfb);
    printf("%s: rc=%d ttfb=%d elapsed=%d opens=%d closes=%d\n",
           name, rc, ttfb, ms, opens, closes);
    return rc != expected || ttfb != 73 || ms != elapsed ||
           opens != attempts || closes != opens || live;
}

int main(void) {
    const struct event whole[] = {{73, 5}, {73, -1}};
    const struct event split[] = {{73, 1}, {300, 3}, {600, 5}, {600, -1}};
    const struct event header_only[] = {{73, 4}, {300, -1}};
    const struct event delayed_payload[] = {{73, 4}, {880, 5}, {880, -1}};
    const struct event late_payload[] = {{73, 4}, {1000, 5}, {1000, -1}};
    const struct event eof[] = {{73, 1}, {300, -1}};
    /* Последний кусок позже срока от запроса, но раньше срока от первого байта. */
    const struct event late[] = {{73, 1}, {1020, 5}, {1020, -1}};
    int fail = run("whole", whole, 0, 1, 73);
    fail |= run("split", split, 0, 1, 600);
    /* Штатная повторная цель получает собственное соединение и бюджет. */
    fail |= run("header only", header_only, TR_ECLOSED, 2, 600);
    fail |= run("delayed payload", delayed_payload, 0, 1, 880);
    fail |= run("payload at expired deadline", late_payload, TR_EIO, 2, 2000);
    retry_events = delayed_payload;
    fail |= run("second target answers", header_only, 0, 2, 1180);
    retry_events = NULL;
    fail |= run("eof", eof, TR_ECLOSED, 2, 600);
    fail |= run("timeout", late, TR_EIO, 2, 2000);
    /* VLESS header, first Vision frame (UUID + CONTINUE, zero data, two
     * padding bytes), then an END frame carrying one actual byte. */
    const unsigned char framed[] = {0,0, 0,0,0,0,0,0,0x40,0,0x80,0,0,0,0,0,0,1,
                                    0,0,0,0,2,0,0, 1,0,1,0,0,'H'};
    memcpy(response, framed, sizeof framed);
    vision = 1;
    const struct event padded[] = {{73, 25}, {870, sizeof framed}, {870, -1}};
    const struct event fragmented[] = {{73, 1}, {100, 8}, {200, 21}, {300, 24},
                                       {400, sizeof framed - 1}, {900, sizeof framed}, {900, -1}};
    const struct event padding_only[] = {{73, 25}, {400, -1}};
    fail |= run("Vision padding then payload", padded, 0, 1, 870);
    fail |= run("fragmented Vision, delayed payload byte", fragmented, 0, 1, 900);
    fail |= run("Vision padding only", padding_only, TR_ECLOSED, 2, 800);
    return fail;
}
