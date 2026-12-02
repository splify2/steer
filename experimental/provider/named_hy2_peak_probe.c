/* SPDX-License-Identifier: GPL-3.0-only */
/* Optional link-time observer for named_hy2_peak.py. All three wrappers run on
 * the transport owner. No retained packets, extra worker or change to credit. */
#include "hy2_tcp_client.h"
#include "quic.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

ssize_t __real_steer_hy2_tcp_write(struct steer_hy2_tcp *, const void *, size_t);
ssize_t __real_qc_stream_send(struct qc *, int64_t, const uint8_t *, size_t, int);
void __real_qc_free(struct qc *);

struct lane { struct qc *q; int64_t sid; unsigned prefix; size_t body; };
static struct lane lanes[32];
static int app_write, published;

ssize_t __wrap_steer_hy2_tcp_write(struct steer_hy2_tcp *f, const void *buf, size_t n) {
    assert(!app_write); app_write = 1;
    ssize_t r = __real_steer_hy2_tcp_write(f, buf, n);
    app_write = 0;
    return r;
}

/* Snapshot every live payload stream in the SAME owner turn; a sum of
 * per-connection high-water marks wouldn't demonstrate a concurrent peak. */
static void snapshot(void) {
    size_t pending[32] = {0}, useful[32] = {0};
    unsigned n = 0;
    for (unsigned i = 0; i < 32; ++i) if (lanes[i].q) {
        struct lane *l = &lanes[i];
        if (qc_stream_room(l->q, l->sid) != 0) return;
        pending[n] = qc_stream_buffered(l->q, l->sid);  /* total - acked, not wire bytes in flight */
        useful[n] = l->body < pending[n] ? l->body : pending[n]; /* header precedes body */
        if (!pending[n] || useful[n] != pending[n]) return;
        ++n;
    }
    const char *want = getenv("STEER_TEST_PEAK_N");
    if (!want || n != (unsigned)atoi(want)) return;
    const char *path = getenv("STEER_TEST_PEAK_FILE");
    char tmp[1024]; int len = snprintf(tmp, sizeof tmp, "%s.tmp", path);
    assert(len > 0 && (size_t)len < sizeof tmp);
    struct timespec ts; assert(!clock_gettime(CLOCK_MONOTONIC, &ts));
    FILE *f = fopen(tmp, "w"); assert(f);
    fprintf(f, "%lld\n", (long long)ts.tv_sec * 1000000000 + ts.tv_nsec);
    for (unsigned i = 0; i < n; ++i) fprintf(f, "%zu %zu\n", pending[i], useful[i]);
    assert(!fclose(f) && !rename(tmp, path));
    published = 1;
}

ssize_t __wrap_qc_stream_send(struct qc *q, int64_t sid, const uint8_t *d, size_t n, int fin) {
    ssize_t r = __real_qc_stream_send(q, sid, d, n, fin);
    if (!app_write || published || r <= 0 || !getenv("STEER_TEST_PEAK_FILE")) return r;
    unsigned i = 0;
    while (i < 32 && lanes[i].q && lanes[i].q != q) ++i;
    assert(i < 32);
    struct lane *l = &lanes[i];
    if (!l->q) { l->q = q; l->sid = sid; }
    assert(l->sid == sid);
    size_t off = 0;
    const char end[] = "\r\n\r\n";
    while (l->prefix < 4 && off < (size_t)r) {
        uint8_t ch = d[off++];
        l->prefix = ch == (uint8_t)end[l->prefix] ? l->prefix + 1 : (unsigned)(ch == '\r');
    }
    l->body += (size_t)r - off; /* only accepted Content-Length body bytes */
    if (l->body) snapshot();
    return r;
}

void __wrap_qc_free(struct qc *q) {
    for (unsigned i = 0; i < 32; ++i) if (lanes[i].q == q) lanes[i] = (struct lane){0};
    __real_qc_free(q);
}
