#include "wbcandidate.h"
#include "jsonw.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
int wb_random_id(char id[33]) {
    unsigned char b[16];
    size_t pos = 0;
    while (pos < sizeof b) {
        ssize_t n = getrandom(b + pos, sizeof b - pos, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        pos += n;
    }
    for (int i = 0; i < 16; i++)
        sprintf(id + 2 * i, "%02x", b[i]);
    return 0;
}
static int cmp(const void *pa, const void *pb) {
    const struct wb_candidate *a = pa, *b = pb;
    int x = a->verdict != WB_ELIGIBLE, y = b->verdict != WB_ELIGIBLE;
    if (x != y)
        return x - y;
    if (!x && a->ru_fallback != b->ru_fallback)
        return a->ru_fallback - b->ru_fallback;
    int ak = a->loss < 0 ? 101 : a->loss, bk = b->loss < 0 ? 101 : b->loss;
    if (ak != bk)
        return ak - bk;
    if (a->rtt != b->rtt)
        return a->rtt < 0 ? 1 : b->rtt < 0 ? -1 : a->rtt < b->rtt ? -1 : 1;
    if (a->seen_rank != b->seen_rank)
        return a->seen_rank - b->seen_rank;
    int c = strcmp(a->ip, b->ip);
    return c ? c : (int)a->port - (int)b->port;
}
int wb_candidates_add(struct wb_candidates *s, const struct wb_candidate *p) {
    struct wb_candidate v = *p;
    unsigned char a[16];
    int fam = strchr(p->ip, ':') ? AF_INET6 : AF_INET;
    if (!p->port || p->port > 65535 || p->verdict < 0 || p->verdict > WB_UNKNOWN || p->loss < -1 || p->loss > 100 ||
        !inet_pton(fam, p->ip, a) || !inet_ntop(fam, a, v.ip, sizeof v.ip))
        return -1;
    v.token[0] = 0;
    for (int i = 0; i < s->n; i++)
        if (v.port == s->pt[i].port && !strcmp(v.ip, s->pt[i].ip)) {
            if (cmp(&v, &s->pt[i]) < 0)
                s->pt[i] = v;
            return 0;
        }
    if (s->n < WB_POINTS)
        s->pt[s->n++] = v;
    else {
        s->truncated = 1;
        int worst = 0;
        for (int i = 1; i < s->n; i++)
            if (cmp(&s->pt[i], &s->pt[worst]) > 0)
                worst = i;
        if (cmp(&v, &s->pt[worst]) < 0)
            s->pt[worst] = v;
    }
    return 0;
}
int wb_candidates_finish(struct wb_candidates *s, const struct wb_binding *b, int64_t mono, int64_t wall) {
    s->bind = *b;
    s->until = 0;
    if (wb_random_id(s->id))
        return -1;
    qsort(s->pt, s->n, sizeof *s->pt, cmp);
    for (int i = 0; i < s->n; i++)
        if (s->pt[i].verdict == WB_ELIGIBLE && wb_random_id(s->pt[i].token))
            return -1;
    s->expires = wall + WB_TTL;
    s->until = mono + WB_TTL;
    return 0;
}
const struct wb_candidate *wb_candidate_find(const struct wb_candidates *s, const struct wb_binding *b, int64_t now,
                                             const char *id) {
    const struct wb_binding *k = &s->bind;
    if (!id || strlen(id) != 32 || now >= s->until || now < s->until - WB_TTL || strcmp(k->rev, b->rev) ||
        strcmp(k->out, b->out) || strcmp(k->over, b->over) || k->slot != b->slot || k->mark != b->mark ||
        k->session_generation != b->session_generation || k->generation != b->generation ||
        memcmp(k->profile, b->profile, sizeof k->profile) || k->transport != b->transport)
        return NULL;
    for (int i = 0; i < s->n; i++)
        if (!strcmp(id, s->pt[i].token))
            return &s->pt[i];
    return NULL;
}
static void str(FILE *f, const char *s) {
    if (*s)
        jsonw_str(f, s);
    else
        fputs("null", f);
}
static void num(FILE *f, int v) {
    if (v < 0)
        fputs("null", f);
    else
        fprintf(f, "%d", v);
}
void wb_candidates_json(FILE *f, const struct wb_candidates *s) {
    static const char *const names[] = {"eligible", "unreachable", "geo_rejected", "bad_https", "unknown"};
    fprintf(f, "{\"scan_id\":\"%s\",\"expires_at\":%lld,\"filtered\":%d,\"torn\":%d,\"truncated\":%s,\"points\":[",
            s->id, (long long)s->expires, s->filtered, s->torn, s->truncated ? "true" : "false");
    for (int i = 0; i < s->n; i++) {
        const struct wb_candidate *p = s->pt + i;
        fprintf(f, "%s{\"candidate_id\":", i ? "," : "");
        str(f, p->token);
        fprintf(f, ",\"endpoint\":{\"ip\":\"%s\",\"port\":%u},\"verdict\":\"%s\",\"loss_pct\":", p->ip, p->port,
                names[p->verdict]);
        num(f, p->loss);
        if (p->ru_fallback) fputs(",\"fallback\":\"ru_colo_fallback\"", f);
        fputs(",\"rtt_ms\":", f);
        num(f, p->rtt);
        fputs(",\"colo\":", f);
        str(f, p->colo);
        fputs(",\"colo_country\":", f);
        str(f, p->cc);
        fputs(",\"seen_country\":", f);
        str(f, p->seen);
        fputs(",\"city\":", f);
        str(f, p->city);
        fprintf(f, ",\"warp\":%s}", p->warp < 0 ? "null" : p->warp ? "true" : "false");
    }
    fputs("]}", f);
}
