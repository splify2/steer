/* warpbox API 1. The daemon hands a private snapshot to the adapter on stdin.
 * Nothing here reads a spec or a registration. Mutations need a second, live
 * capability (owner_fd); its lifetime is bounded by the daemon's apply queue. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "wbcontrol.h"
#include "wbpolicy.h"
#include "wbtask.h"
#include "wbregpolicy.h"
#include "jsonw.h"

#define DAY 86400
#define MAX_IDS 128
static const char *str(const struct pkj *j, const char *k) {
    return pkj_str(pkj_get(j, k));
}
static long num(const struct pkj *j, const char *k, long def) {
    long v;
    return pkj_long(pkj_get(j, k), &v) ? def : v;
}
static void js(const char *v) {
    if (v)
        jsonw_str(stdout, v);
    else
        fputs("null", stdout);
}
static void jnum(const struct pkj *v) {
    fputs(v && v->t == PKJ_NUM && v->integer ? v->s : "null", stdout);
}
static int err(const char *code) {
    printf("{\"schema\":1,\"ok\":false,\"error\":{\"code\":\"%s\",\"message\":\"%s\",\"args\":{},\"retry_after_s\":"
           "null}}\n",
           code, code);
    return !strcmp(code, "invalid_argument") ? 2 : 1;
}
static int hexid(const char *s, size_t n) {
    return s && strlen(s) == n && strspn(s, "0123456789abcdef") == n;
}
static int outname(const char *s) {
    return s && *s && strlen(s) <= 31 &&
           strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") == strlen(s);
}
static const struct pkj *row(const struct pkj *a, const char *name) {
    for (size_t i = 0; i < pkj_len(a); i++)
        if (!strcmp(str(a->v[i], "out") ?: "", name)) return a->v[i];
    return NULL;
}
static int slotof(const struct pkj *ms, const char *name) {
    if (name)
        for (size_t i = 0; i < pkj_len(ms); i++)
            if (!strcmp(str(ms->v[i], "out") ?: "", name)) return (int)i + 1;
    return 0;
}
static void slotprint(int n) {
    if (n)
        printf("%d", n);
    else
        fputs("null", stdout);
}
static void string_field(const struct pkj *obj, const char *name) {
    printf(",\"%s\":", name);
    js(str(obj, name));
}
static void counter(const struct pkj *m, const struct pkj *awg, const char *key, const char *old) {
    const struct pkj *v = pkj_get(awg, old);
    const char *s = v && v->t == PKJ_NUM ? v->s : str(m, key);
    printf(",\"%s\":", key);
    js(s && *s && strlen(s) <= 20 && strspn(s, "0123456789") == strlen(s) ? s : NULL);
}
struct history {
    char id[33];
    long long at;
    int member, done;
};
#define HISTORY_MAX 20
static int receipt_dir(const struct pkj *ctx, int create);
static int read_history(int dir, const char *out, struct history events[HISTORY_MAX]);
static void active_id(int dir, const char *out, char id[33]);
#define WB_BASE_ACTIONS "[\"repair_reset\",\"scan\"]"
#define WB_WATCH_ACTIONS "[\"repair_reset\",\"scan\",\"apply_candidate\",\"unpin\",\"repick\",\"restart\",\"rotate\"]"
static int status(const struct pkj *ctx) {
    const char *e = str(ctx, "error");
    if (e && strcmp(e, "not_applied")) return err(e);
    const struct pkj *ms = pkj_get(ctx, "members"), *order = pkj_get(ctx, "order"), *state = pkj_get(ctx, "state"),
                     *keys = pkj_get(ctx, "keys");
    char why[120];
    const char *raw = str(ctx, "state_json");
    struct pkj *parsed = raw ? pkj_parse(raw, strlen(raw), why, sizeof why) : NULL;
    if (raw) state = parsed;
    long pid = num(ctx, "pid", 0);
    if (!pid || num(state, "pid", 0) != pid ||
        (pkj_get(state, "run") && strcmp(str(ctx, "run") ?: "", str(state, "run") ?: "-")))
        state = NULL;
    const struct pkj *reports = pkj_get(state, "members");
    int selected = slotof(ms, str(ctx, "selected"));
    int mq = !strcmp(str(keys, "transport") ?: "awg", "masque"), used = 0, healthy = 0, known = 0;
    int strict = !strcmp(str(keys, "geo_policy") ?: "", "enforce") &&
                 (str(keys, "countries") || str(keys, "exclude_countries") || pkj_len(pkj_get(keys, "countries")) ||
                  pkj_len(pkj_get(keys, "exclude_countries")));
    const char *mode = pkj_str(pkj_path(keys, "repair.mode")) ?: "legacy";
    printf("{\"schema\":1,\"ok\":true,\"source\":");
    js(e ? NULL : "managed");
    string_field(ctx, "out");
    string_field(ctx, "config_rev");
    fputs(",\"transport\":", stdout);
    js(e ? NULL : mq ? "masque" : "awg");
    string_field(ctx, "pick");
    fputs(",\"in_use\":", stdout);
    fputs(pkj_bool(pkj_get(ctx, "in_use"), &used) ? "null" : used ? "true" : "false", stdout);
    fputs(",\"order\":[", stdout);
    for (size_t i = 0; i < pkj_len(order); i++) {
        if (i) putchar(',');
        slotprint(slotof(ms, pkj_str(order->v[i])));
    }
    fputs("],\"members\":[", stdout);
    for (size_t i = 0; i < pkj_len(ms); i++) {
        const struct pkj *m = ms->v[i], *r = row(reports, str(m, "out")), *awg = pkj_get(m, "awg"),
                         *metrics = pkj_get(r, "metrics"), *geo = pkj_get(r, "geo");
        int ok = 0;
        const char *health = str(r, "health"), *reason = str(r, "reason"), *verdict = str(geo, "verdict");
        if (!health) health = !pkj_bool(pkj_get(r, "ok"), &ok) ? (ok ? "healthy" : "down") : "unknown";
        long stamp = num(geo, "observed_at", 0);
        time_t now = time(NULL);
        if (strict && (stamp <= 0 || now < stamp || now - stamp >= 180)) verdict = "unknown";
        if (strict && (num(m, "eligible", 0) != 1 || !verdict || strcmp(verdict, "allowed"))) {
            health = "ineligible";
            int rejected = verdict && !strcmp(verdict, "rejected");
            if (!reason || !strncmp(reason, "geo_", 4))
                reason = rejected ? "geo_rejected" : "geo_unknown";
            verdict = rejected ? "rejected" : "unknown";
        }
        if (!strcmp(health, "healthy"))
            healthy++;
        else if (selected == (int)i + 1)
            selected = 0;
        known += strcmp(health, "unknown") != 0;
        printf("%s{\"member\":%zu", i ? "," : "", i + 1);
        string_field(m, "out");
        string_field(m, "device");
        fputs(",\"impl\":", stdout);
        js(mq && r ? "masque" : str(awg, "impl"));
        string_field(mq ? NULL : r, "mask");
        string_field(mq ? NULL : r, "junk_profile");
        const struct pkj *reg = pkj_get(r, "registration");
        int verified = 0;
        pkj_bool(pkj_get(reg, "verified"), &verified);
        fputs(",\"registration\":{\"via\":", stdout);
        js(str(reg, "via"));
        string_field(reg, "api");
        printf(",\"verified\":%s}", verified ? "true" : "false");
        fputs(",\"health\":", stdout);
        js(health);
        fputs(",\"reason\":", stdout);
        js(reason);
        fputs(",\"reason_message\":", stdout);
        js(reason && !strcmp(reason, WB_COUNTRY_RESERVE) ? WB_COUNTRY_RESERVE_MSG :
           reason && !strcmp(reason, WB_COUNTRY_MISS) ? WB_COUNTRY_MISS_MSG :
           reason && !strcmp(reason, WB_KEY_REJECTED) ? WB_KEY_REJECTED_MSG : NULL);
        fputs(",\"endpoint\":", stdout);
        if (str(r, "ip") && num(r, "port", 0) > 0) {
            fputs("{\"ip\":", stdout);
            js(str(r, "ip"));
            printf(",\"port\":%ld}", num(r, "port", 0));
        } else
            fputs("null", stdout);
        fputs(",\"pin\":", stdout);
        if (num(r, "pin_since", 0) > 0 && str(r, "ip")) {
            fputs("{\"endpoint\":{\"ip\":", stdout);
            js(str(r, "ip"));
            printf(",\"port\":%ld},\"since\":%ld}", num(r, "port", 0), num(r, "pin_since", 0));
        } else
            fputs("null", stdout);
        fputs(",\"geo\":{\"colo\":", stdout);
        js(geo ? str(geo, "colo") : str(r, "colo"));
        string_field(geo, "ip");
        string_field(geo, "colo_country");
        fputs(",\"seen_country\":", stdout);
        js(geo ? str(geo, "seen_country") : str(r, "seen"));
        string_field(geo, "city");
        int warp = 0;
        printf(",\"warp\":%s,\"observed_at\":", pkj_bool(pkj_get(geo, "warp"), &warp) ? "null"
                                                : warp                                ? "true"
                                                                                      : "false");
        jnum(pkj_get(geo, "observed_at"));
        fputs(",\"verdict\":", stdout);
        js(verdict ?: "not_enforced");
        fputs("},\"metrics\":{\"handshake_age_s\":", stdout);
        jnum(awg ? pkj_get(awg, "handshake_ago") : pkj_get(metrics, "handshake_age_s"));
        fputs(",\"connect_age_s\":", stdout);
        jnum(pkj_get(metrics, "connect_age_s"));
        fputs(",\"last_probe_at\":", stdout);
        jnum(pkj_get(metrics, "last_probe_at"));
        counter(metrics, awg, "rx_bytes", "rx");
        counter(metrics, awg, "tx_bytes", "tx");
        fputs("},\"generation\":", stdout);
        jnum(pkj_get(r, "generation"));
        printf(",\"capabilities\":%s}",
               r ? (pkj_get(ctx, "watch") && pkj_get(ctx, "watch")->b ? WB_WATCH_ACTIONS : WB_BASE_ACTIONS) : "[]");
    }
    fputs("],\"selected\":", stdout);
    slotprint(selected);
    fputs(",\"phase\":", stdout);
    js(e                                         ? "not_applied"
       : !pid                                    ? "stopped"
       : !known                                  ? "starting"
       : !healthy                                ? "failed"
       : selected && healthy == (int)pkj_len(ms) ? "ready"
                                                 : "degraded");
    struct history events[HISTORY_MAX];
    char active[33] = "";
    int n = 0;
    int dir = receipt_dir(ctx, 0);
    const char *out = str(ctx, "out");
    if (dir >= 0 && outname(out)) {
        n = read_history(dir, out, events);
        active_id(dir, out, active);
    }
    if (dir >= 0) close(dir);
    printf(",\"sampled_at\":%lld,\"active_job\":", (long long)time(NULL));
    js(*active ? active : NULL);
    fputs(",\"repair\":{\"mode\":", stdout);
    js(e ? NULL : mode);
    long check = 0;
    for (size_t i = 0; i < pkj_len(reports); i++) {
        long v = num(pkj_get(reports->v[i], "metrics"), "last_probe_at", 0);
        if (v > check)
            check = v;
    }
    fputs(",\"last_check_at\":", stdout);
    if (check)
        printf("%ld", check);
    else
        fputs("null", stdout);
    fputs(",\"max_attempts\":", stdout);
    if (!strcmp(mode, "scheduled") || (!mq && !strcmp(mode, "legacy")))
        printf("%ld", num(pkj_get(keys, "repair"), "max_attempts", 4));
    else
        fputs("null", stdout);
    fputs(",\"members\":[", stdout);
    for (size_t i = 0; i < pkj_len(ms); i++) {
        const struct pkj *r = row(reports, str(ms->v[i], "out")), *fix = pkj_get(r, "fix");
        printf("%s{\"member\":%zu", i ? "," : "", i + 1);
        const char *const nums[] = {"dead_since", "attempts", "next_attempt_at"};
        for (int k = 0; k < 3; k++) {
            printf(",\"%s\":", nums[k]);
            jnum(pkj_get(fix, nums[k]));
        }
        fputs(",\"state\":", stdout);
        js(str(fix, "state") ?: (!strcmp(mode, "off") ? "off" : "idle"));
        string_field(fix, "reason");
        string_field(fix, "last_result");
        fputc('}', stdout);
    }
    fputs("],\"events\":[", stdout);
    const struct pkj *log = pkj_get(state, "fix_events");
    if (pkj_len(log)) {
        for (size_t i = 0; i < pkj_len(log) && i < 5; i++) {
            if (i)
                putchar(',');
            const struct pkj *event = log->v[i];
            fputs("{\"at\":", stdout);
            jnum(pkj_get(event, "at"));
            fputs(",\"member\":", stdout);
            jnum(pkj_get(event, "member"));
            string_field(event, "code");
            fputs(",\"args\":{}}", stdout);
        }
    } else
        for (int i = 0; i < n && i < 5; i++) {
            printf("%s{\"at\":%lld,\"member\":", i ? "," : "", events[i].at);
            slotprint(events[i].member);
            printf(",\"code\":\"%s\",\"args\":{\"job_id\":\"%s\"}}", events[i].done ? "repair_reset" : "interrupted",
                   events[i].id);
        }
    puts("]}}");
    pkj_free(parsed);
    return 0;
}

/* A receipt is also an intent record. ASCII fixed fields (no user text or
 * keys), atomic replacement + directory fsync. Files survive helper deletion.
 * Only one short commit under the daemon queue. A writer's crash releases the
 * directory flock; a remaining intent then means interrupted, never replay. */
struct receipt {
    char rev[33], result[257], candidate[33];
    int flags;
    long long created, finished;
    int member, n, state, act;
};
enum { QUEUED, DONE, INTERRUPTED };
static int private_dir(int dir, const char *name, int create) {
    if (create && mkdirat(dir, name, 0700) && errno != EEXIST) return -1;
    int fd = openat(dir, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    struct stat s;
    if (fd >= 0 && (fstat(fd, &s) || s.st_uid != geteuid() || (s.st_mode & 077))) {
        close(fd);
        errno = EPERM;
        return -1;
    }
    return fd;
}
static int receipt_dir(const struct pkj *ctx, int create) {
    const char *base = getenv("STEER_PLUGIN_CONF"), *inst = str(ctx, "instance");
    if (!base || !hexid(inst, 16)) {
        errno = EINVAL;
        return -1;
    }
    /* The daemon supplies <etc>/conf/<plugin>. Refuse a redirected or
     * replaceable conf directory, not just symlinks at the receipt leaf. */
    char *path = strdup(base);
    if (!path) return -1;
    char *leaf = strrchr(path, '/');
    if (!leaf || leaf == path || !outname(leaf + 1)) { free(path); errno = EINVAL; return -1; }
    *leaf++ = 0;
    int parent = -1, conf = -1;
    struct stat st;
    if (create && mkdir(path, 0755) && errno != EEXIST) goto finish;
    conf = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (conf < 0 || fstat(conf, &st)) goto finish;
    if (st.st_uid != geteuid() || (st.st_mode & 022)) { errno = EPERM; goto finish; }
    if (create && mkdirat(conf, leaf, 0700) && errno != EEXIST) goto finish;
    parent = openat(conf, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (parent >= 0 && (fstat(parent, &st) || st.st_uid != geteuid() || (st.st_mode & 022) ||
                        (create && fsync(conf)))) {
        close(parent); parent = -1; errno = EPERM;
    }
finish: {
        int e = errno;
        if (conf >= 0) close(conf);
        free(path);
        errno = e;
    }
    if (parent < 0) return -1;
    char name[48];
    snprintf(name, sizeof name, "jobs-%s", inst);
    int dir = private_dir(parent, name, create);
    int saved = errno;
    if (dir >= 0 && create && fsync(parent)) {
        saved = errno;
        close(dir);
        dir = -1;
    }
    close(parent);
    errno = saved;
    return dir;
}
static int save(int dir, const char *name, const struct receipt *r) {
    unlinkat(dir, ".next", 0);
    int fd = openat(dir, ".next", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int ok = dprintf(fd, "%d %s %lld %lld %d %d %d %s %d %s\n", r->act + 1, r->rev, r->created, r->finished, r->member,
                     r->n, r->state, r->result, r->flags, *r->candidate ? r->candidate : "-") > 0 &&
             !fsync(fd);
    if (close(fd) || !ok || renameat(dir, ".next", dir, name) || fsync(dir)) return -1;
    return 0;
}
static int load(int dir, const char *name, struct receipt *r) {
    memset(r, 0, sizeof *r);
    int fd = openat(dir, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_size > 512 || s.st_uid != geteuid() || (s.st_mode & 077)) {
        close(fd);
        return -1;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }
    char extra;
    int version=0;
    int n = fscanf(f, "%d %32s %lld %lld %d %d %d %256s %d %32s %c", &version, r->rev, &r->created, &r->finished,
                   &r->member, &r->n, &r->state, r->result, &r->flags, r->candidate, &extra);
    if (!strcmp(r->candidate, "-"))
        r->candidate[0] = 0;
    fclose(f);
    r->act=version-1;
    return (n == 10 || (n == 8 && (r->act == WB_RESET || r->act == WB_SCAN || r->act == WB_RESTART))) && r->act >= 0 &&
                   r->act <= WB_ROTATE && hexid(r->rev, 32) && r->n >= 1 && r->n <= 255 && r->member >= 0 &&
                   r->member <= r->n && r->state >= 0 && r->state <= INTERRUPTED && strlen(r->result) == (size_t)r->n &&
                   strspn(r->result, "-01") == strlen(r->result)
               ? 1
               : -1;
}
/* The bounded, non-secret audit ring is independent of receipt expiry. The
 * authoritative transaction result remains the receipt, not this projection. */
static int read_history(int dir, const char *out, struct history events[HISTORY_MAX]) {
    char path[64];
    snprintf(path, sizeof path, ".history-%s", out);
    int fd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? 0 : -1;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || (s.st_mode & 077) || s.st_uid != geteuid() || s.st_size > 2048) {
        close(fd);
        return -1;
    }
    FILE *f = fdopen(fd, "r");
    if (!f) {
        close(fd);
        return -1;
    }
    int n = 0;
    while (n < HISTORY_MAX) {
        struct history *e = &events[n];
        int rc = fscanf(f, "%32s %lld %d %d", e->id, &e->at, &e->member, &e->done);
        if (rc == EOF && !ferror(f)) break;
        if (rc != 4 || !hexid(e->id, 32) || e->member < 0 || e->member > 255 || (e->done != 0 && e->done != 1)) {
            n = -1;
            break;
        }
        ++n;
    }
    fclose(f);
    return n;
}
static int audit(int dir, const char *out, const char *id, const struct receipt *r) {
    struct history v[HISTORY_MAX];
    int n = read_history(dir, out, v);
    if (n < 0) return -1;
    for (int i = 0; i < n; ++i)
        if (!strcmp(v[i].id, id)) {
            if (v[i].done == (r->state == DONE) && v[i].at == r->finished) return 0;
            memmove(v + i, v + i + 1, (n - i - 1) * sizeof *v);
            --n;
            break;
        }
    /* A terminal receipt outlived its audit rename, or outlived the ring. */
    if (n == HISTORY_MAX && r->finished <= v[n - 1].at) return 0;
    char path[64];
    snprintf(path, sizeof path, ".history-%s", out);
    unlinkat(dir, ".audit-next", 0);
    int fd = openat(dir, ".audit-next", O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    int ok = dprintf(fd, "%s %lld %d %d\n", id, r->finished, r->member, r->state == DONE) > 0;
    for (int i = 0; ok && i < n && i < HISTORY_MAX - 1; i++)
        ok = dprintf(fd, "%s %lld %d %d\n", v[i].id, v[i].at, v[i].member, v[i].done) > 0;
    ok = ok && !fsync(fd);
    return close(fd) || !ok || renameat(dir, ".audit-next", dir, path) || fsync(dir) ? -1 : 0;
}
static void marker_id(int dir,const char *path,const char *out,char id[33]) {
    int fd=openat(dir,path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return;
    struct stat st;
    char data[80];
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 077) &&
        flock(fd, LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK) {
        ssize_t n = pread(fd, data, sizeof(data) - 1, 0);
        size_t len = strlen(out);
        if (n == (ssize_t)(len + 33)) {
            data[n] = 0;
            if (!memcmp(data, out, len) && data[len] == '@' && hexid(data + len + 1, 32))
                memcpy(id, data + len + 1, 33);
        }
    }
    close(fd);
}
static void active_id(int dir, const char *out, char id[33]) {
    char path[64];
    snprintf(path, sizeof path, ".work-%s", out);
    const char *markers[] = {path, ".active"};
    for (size_t i = 0; i < sizeof markers / sizeof *markers; i++) {
        marker_id(dir, markers[i], out, id);
        if (!*id) continue;
        char file[80];
        snprintf(file, sizeof file, "%s@%s", out, id);
        struct receipt r;
        if (load(dir, file, &r) != 1 || r.state == QUEUED)
            return;
        id[0] = 0; /* A terminal receipt outlives even a stray copy of the marker FD. */
    }
}
/* The directory lock serializes writers. A separate lock identifies the actual
 * mutation, not stale intents from an unrelated interrupted request. */
static int active_start(int dir,const char *name,const char *path) {
    unlinkat(dir,path,0);
    int fd=openat(dir,path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd >= 0 && (write(fd, name, strlen(name)) != (ssize_t)strlen(name) || flock(fd, LOCK_EX | LOCK_NB))) {
        close(fd);
        return -1;
    }
    return fd;
}
static int job(const char *id, const struct receipt *r, int ack) {
    const char *state = r->state == DONE ? "succeeded" : r->state == INTERRUPTED ? "failed" : "queued";
    printf("{\"schema\":1,\"ok\":true,\"job_id\":\"%s\",\"config_rev\":\"%s\",\"action\":\"%s\",\"state\":\"%"
           "s\"",
           id, r->rev, wb_action_name(r->act),ack ? "queued" : state);
    if (ack) {
        puts("}");
        return 0;
    }
    printf(",\"created_at\":%lld,\"updated_at\":%lld,\"finished_at\":", r->created, r->finished ?: r->created);
    if (r->finished)
        printf("%lld", r->finished);
    else
        fputs("null", stdout);
    printf(",\"phase\":%s,\"scan\":null,\"results\":[", r->state ? "\"done\"" : "null");
    int first = 1;
    for (int i = 1; i <= r->n; i++)
        if (!r->member || r->member == i) {
            printf("%s{\"member\":%d,\"state\":\"%s\",\"old_endpoint\":null,\"new_endpoint\":null,\"old_preserved\":%s,"
                   "\"error\":%s}",
                   first ? "" : ",", i,
                   r->state == DONE          ? (r->result[i - 1] == '1' ? "changed" : "unchanged")
                   : r->state == INTERRUPTED ? "failed"
                                             : "pending",
                   r->state == DONE ? "true" : "null",
                   r->state == INTERRUPTED
                       ? "{\"code\":\"interrupted\",\"message\":\"interrupted\",\"args\":{},\"retry_after_s\":null}"
                       : "null");
            first = 0;
        }
    puts("]}");
    return 0;
}
/* A finished async report is authoritative even if the actor died immediately
 * after rename. Never convert an active, unlocked-directory scan into interrupted. */
static int report(int dir, const char *file, const char *id, const struct receipt *r) {
    char path[112];
    snprintf(path, sizeof path, ":result-%s", file);
    int fd = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    struct stat st;
    char *buf = NULL;
    int rc = -1;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077) || st.st_size < 2 ||
        st.st_size > 262144)
        goto end;
    buf = malloc(st.st_size + 1);
    if (!buf || read(fd, buf, st.st_size) != st.st_size)
        goto end;
    buf[st.st_size] = 0;
    if (buf[0] != '{' || buf[st.st_size - 1] != '}' || strchr(buf, '\n'))
        goto end;
    printf("{\"schema\":1,\"ok\":true,\"action\":\"%s\",\"job_id\":\"%s\",\"config_rev\":\"%s\",\"created_at\":%lld,"
           "\"phase\":\"done\",%s\n",
           wb_action_name(r->act),id, r->rev, r->created, buf + 1);
    rc = 1;
end:
    free(buf);
    close(fd);
    return rc;
}
/* Completed rows are durable and contain only public results. Retrieve the
 * current phase independently: a missing/old phase can never complete a row. */
static int progress(int dir, const char *file, const char *id, const struct receipt *r, int live) {
    char path[112], phase[16] = "prepare", why[100];
    int slot = r->member;
    long long at = r->created;
    snprintf(path, sizeof path, ":phase-%s", file);
    int fd = openat(dir, path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return 0;
    char buf[81] = {0};
    struct stat st;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 077) &&
             st.st_size > 0 && st.st_size < 80 && read(fd, buf, st.st_size) == st.st_size;
    close(fd);
    if (!ok || sscanf(buf, "%d %15[a-z] %lld", &slot, phase, &at) != 3 || slot < 1 || slot > r->n)
        return -1;
    snprintf(path, sizeof path, ":rows-%s", file);
    fd = openat(dir, path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    char *raw = NULL;
    struct pkj *rows = NULL;
    if (fd >= 0) {
        ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() && !(st.st_mode & 077) &&
             st.st_size >= 2 && st.st_size <= 262144 && (raw = malloc(st.st_size + 1)) &&
             read(fd, raw, st.st_size) == st.st_size;
        close(fd);
        if (!ok || !(rows = pkj_parse(raw, st.st_size, why, sizeof why)) || rows->t != PKJ_ARR) {
            free(raw);
            pkj_free(rows);
            return -1;
        }
        raw[st.st_size - 1] = 0;
    }
    int seen[256] = {0}, good = 0;
    for (size_t i = 0; i < pkj_len(rows); i++) {
        long k = num(rows->v[i], "member", 0);
        if (k < 1 || k > r->n || seen[k]++) {
            free(raw);
            pkj_free(rows);
            return -1;
        }
        const char *v = str(rows->v[i], "state");
        good += v && (!strcmp(v, "changed") || !strcmp(v, "unchanged"));
    }
    printf("{\"schema\":1,\"ok\":true,\"action\":\"%s\",\"job_id\":\"%s\",\"config_rev\":\"%s\",\"created_at\":%lld,"
           "\"updated_at\":%lld,\"finished_at\":",
           wb_action_name(r->act), id, r->rev, r->created, at);
    if (live)
        fputs("null", stdout);
    else
        printf("%lld", r->finished ? r->finished : at);
    printf(",\"state\":\"%s\",\"phase\":\"%s\",\"scan\":null,\"results\":[",
           live   ? "running"
           : good ? "partial"
                  : "failed",
           live ? phase : "done");
    int comma = !!pkj_len(rows);
    if (comma)
        fputs(raw + 1, stdout);
    for (int k = 1; k <= r->n; k++)
        if (!seen[k] && (!r->member || r->member == k)) {
            printf("%s{\"member\":%d,\"state\":\"%s\",\"old_endpoint\":null,\"new_endpoint\":null,\"old_preserved\":"
                   "null,\"error\":%s}",
                   comma ? "," : "", k, live ? (k == slot ? "running" : "pending") : (k == slot ? "failed" : "skipped"),
                   live ? "null"
                        : "{\"code\":\"interrupted\",\"message\":\"interrupted\",\"args\":{},\"retry_after_s\":null}");
            comma = 1;
        }
    puts("]}");
    free(raw);
    pkj_free(rows);
    return 1;
}
static struct pkj *request(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    char buf[8193], why[100];
    size_t n = fread(buf, 1, sizeof buf, f);
    int bad = ferror(f);
    fclose(f);
    return bad || n > 8192 ? NULL : pkj_parse(buf, n, why, sizeof why);
}
static int perform(const struct pkj *ctx, const struct pk_args *a, int read_job, const struct pkj *req) {
    const char *out = a->pos[0], *id = read_job ? a->pos[1] : str(req, "request_id"), *rev = str(req, "config_rev"),
               *act = str(req, "action");
    if (!outname(out) || strcmp(out, str(ctx, "out") ?: "") || !hexid(id, 32))
        return err("invalid_argument");
    int member = 0;
    int action = -1, flags = 0;
    const char *candidate = "";
    long slot = num(req, "member", -1);
    if (!read_job) {
        if (!hexid(rev, 32) || !act || (!str(req, "member") && (slot < 1 || slot > 255)) ||
            (str(req, "member") && strcmp(str(req, "member"), "all")))
            return err("invalid_argument");
        if (slot > 0) member = (int)slot;
        for (size_t i = 0; i < req->n; i++)
            for (size_t j = 0; j < i; j++)
                if (!strcmp(req->k[i], req->k[j])) return err("invalid_argument");
        size_t fields = 4;
        int v;
        for (int k = 0; k <= WB_ROTATE; k++)
            if (!strcmp(act, wb_action_name(k)))
                action = k;
        if (action == WB_APPLY) {
            candidate = str(req, "candidate_id");
            if (!hexid(candidate, 32) || pkj_bool(pkj_get(req, "pin"), &v))
                return err("invalid_argument");
            if (v)
                flags |= WB_PIN_REQUEST;
            fields += 2;
        }
        if (action == WB_REPICK) {
            const char *strategy = str(req, "strategy");
            if (!strategy || (strcmp(strategy, "repair") && strcmp(strategy, "improve")))
                return err("invalid_argument");
            if (!strcmp(strategy, "improve"))
                flags |= WB_IMPROVE;
            fields++;
        }
        if ((action == WB_REPICK || action == WB_ROTATE) && pkj_get(req, "allow_unpin")) {
            if (pkj_bool(pkj_get(req, "allow_unpin"), &v))
                return err("invalid_argument");
            if (v)
                flags |= WB_ALLOW_UNPIN;
            fields++;
        }
        if (req->n != fields)
            return err("invalid_argument");
    }
    int count = (int)pkj_len(pkj_get(ctx, "members"));
    const char *reject = str(ctx, "error");
    if (!read_job && !reject) {
        if (strcmp(rev, str(ctx, "config_rev") ?: ""))
            reject = "stale_revision";
        else if (member > count || count < 1 || count > 255)
            reject = "invalid_argument";
        else if ((action == WB_SCAN || action == WB_APPLY || action == WB_UNPIN) && !member)
            reject = "invalid_argument";
        else if (action < 0)
            reject = "not_supported";
        else if (action > WB_SCAN && (!pkj_get(ctx, "watch") || !pkj_get(ctx, "watch")->b))
            reject = "not_supported";
        else if (num(ctx, "owner_fd", -1) < 0 || num(ctx, "lease_fd", -1) < 0)
            reject = "helper_unavailable";
    }
    int dir = receipt_dir(ctx, !read_job && !reject);
    const char *failure = "io_error";
    int rc = 1, active = -1;
    if (dir < 0) return err(errno != ENOENT ? failure : read_job ? "job_expired" : reject ?: "io_error");
    /* Readers can report queued without waiting. A short reader commit must
     * not make a new manual action look like a competing manual job. */
    int exclusive = flock(dir, LOCK_EX | (read_job ? LOCK_NB : 0)) == 0;
    if (!exclusive && !read_job) {
        close(dir);
        return err(failure);
    }
    char file[80];
    snprintf(file, sizeof file, "%s@%s", out, id);
    struct receipt r = {0};
    int old = load(dir, file, &r);
    time_t now = time(NULL);
    if (old < 0) goto end;
    if (old && now - r.created >= DAY) old = 0;
    if (old) {
        if (!read_job && (strcmp(r.rev, rev) || strcmp(act, wb_action_name(r.act)) || r.member != member ||
                          r.flags != flags || strcmp(r.candidate, candidate))) {
            failure = "idempotency_conflict";
            goto end;
        }
        char live[33]="";active_id(dir,out,live);
        if (r.act != WB_RESET) {
            int got = report(dir, file, id, &r);
            if (got < 0)
                goto end;
            if (got) {
                rc = 0;
                goto leave;
            }
        }
        if (exclusive && r.state == QUEUED && strcmp(live,id)) {
            r.state = INTERRUPTED;
            r.finished = now;
            if (save(dir, file, &r)) goto end;
        }
        if (exclusive && r.state != QUEUED && audit(dir, out, id, &r)) goto end;
        if (r.act != WB_RESET) {
            int got = progress(dir, file, id, &r, r.state == QUEUED && !strcmp(live, id));
            if (got < 0)
                goto end;
            if (got) {
                rc = 0;
                goto leave;
            }
        }
        rc = job(id, &r, 0);
        goto leave;
    }
    if (read_job) {
        failure = "job_expired";
        goto end;
    }
    if (reject) {
        failure = reject;
        goto end;
    }
    char live[33] = "";
    active_id(dir, out, live);
    if (*live) {
        failure = "busy";
        goto end;
    }
    long owner = num(ctx, "owner_fd", -1);
    if (owner < 0) {
        failure = "helper_unavailable";
        goto end;
    }
    int scan_fd = fcntl(dir, F_DUPFD_CLOEXEC, 0);
    if (scan_fd < 0) goto end;
    DIR *d = fdopendir(scan_fd);
    if (!d) {
        close(scan_fd);
        goto end;
    }
    int ids = 0;
    struct dirent *ent;
    for (;;) {
        errno = 0;
        ent = readdir(d);
        if (!ent) {
            if (errno)
                ids = -1;
            break;
        }
        if (ent->d_name[0] == ':' || (ent->d_name[0] == '.' && !strchr(ent->d_name, '@')))
            continue;
        struct receipt item;
        if (load(dir, ent->d_name, &item) != 1) {
            ids = -1;
            break;
        }
        if (now - item.created >= DAY) {
            char detail[300];
            const char *side[] = {":phase-", ":rows-", ":result-"};
            for (size_t k = 0; k < sizeof side / sizeof side[0]; k++) {
                snprintf(detail, sizeof detail, "%s%s", side[k], ent->d_name);
                if (unlinkat(dir, detail, 0) && errno != ENOENT) {
                    ids = -1;
                    break;
                }
                snprintf(detail, sizeof detail, "%s%s.tmp", side[k], ent->d_name);
                if (unlinkat(dir, detail, 0) && errno != ENOENT) {
                    ids = -1;
                    break;
                }
            }
            if (ids < 0)
                break;
            if (unlinkat(dir, ent->d_name, 0)) {
                ids = -1;
                break;
            }
        } else
            ids++;
    }
    closedir(d);
    if (ids < 0)
        goto end;
    if (ids >= MAX_IDS) {
        failure = "rate_limited";
        goto end;
    }
    snprintf(r.rev, sizeof r.rev, "%s", rev);
    r.n = count;
    r.member = member;
    r.created = now;
    r.state = QUEUED;
    r.finished = 0;
    memset(r.result, '-', count);
    r.result[count] = 0;
    r.act = action;
    r.flags = flags;
    strcpy(r.candidate, candidate);
    char marker[64] = ".active";
    if (r.act)
        snprintf(marker, sizeof marker, ".work-%s", out);
    active = active_start(dir, file, marker);
    if (active < 0 || save(dir, file, &r))
        goto end;
    if (r.act != WB_RESET) {
        struct wb_work work = {.t = {.act = r.act, .slot = member, .n = count}, .dir = dir, .active = active};
        work.t.flags = flags;
        strcpy(work.t.candidate, candidate);
        work.t.selected=slotof(pkj_get(ctx,"members"),str(ctx,"selected"));
        strcpy(work.t.id, id);
        strcpy(work.t.rev, rev);
        strcpy(work.t.out, out);
        /* SCM_RIGHTS duplicates the open description: do not hand the
         * instance-wide directory flock to a potentially long-lived scan. */
        work.dir=openat(dir,".",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
        if(work.dir<0)goto end;
        int sent=wb_dispatch(owner,(int)num(ctx,"lease_fd",-1),&work);
        close(work.dir);
        if (sent > 0) {
            if (unlinkat(dir, file, 0) || fsync(dir)) goto end;
            failure = sent == 1 ? "busy" : "cancel_timeout";
            goto end;
        }
        /* An uncertain ACK is not permission to resend. The reader reconciles
         * via the marker inherited by SCM_RIGHTS and the atomic result. */
        rc=job(id,&r,1);goto leave;
    }
    unsigned char changed[256] = {0};
    int answer = wb_owner_request((int)owner, (int)num(ctx, "lease_fd", -1), member, changed);
    if (answer > 0) {
        if (unlinkat(dir, file, 0) || fsync(dir))
            goto end;
        failure = answer == 1 ? "busy" : "cancel_timeout";
        goto end;
    }
    r.state = answer ? INTERRUPTED : DONE;
    if (r.state == DONE)
        for (int i = 0; i < count; i++)
            r.result[i] = changed[i + 1] ? '1' : '0';
    r.finished = time(NULL);
    if (save(dir, file, &r) || audit(dir, out, id, &r)) goto end;
    rc = job(id, &r, 1);
    goto leave;
end:
    rc = err(failure);
leave:
    if (active >= 0) close(active);
    close(dir);
    return rc;
}
int wb_control(const struct pk_args *a) {
    /* A direct CLI invocation is not a trusted broker, even with a spec. */
    if (!getenv("STEER_CTL_CONTEXT")) return err("not_applied");
    char why[120];
    struct pkj *ctx = pkj_load("-", why, sizeof why);
    if (num(ctx, "broker", 0) != 1) {
        pkj_free(ctx);
        return err("not_applied");
    }
    int rc = 0;
    struct pkj *req = NULL;
    if (!strcmp(a->cmd, "warp-caps")) {
        struct wb_reg_policy p;
        if (wb_read_policy(str(ctx, "router_etc"), &p)) {
            pkj_free(ctx);
            return err("io_error");
        }
        printf(
            "{\"schema\":1,\"ok\":true,\"api\":1,\"features\":[\"warp-status\",\"warp-action\",\"warp-job\",\"member_"
            "order\",\"optimization\",\"geo_policy\",\"metrics\"],\"transports\":[\"awg\",\"masque\"],\"sources\":["
            "\"managed\"],\"repair_modes\":[\"legacy\",\"off\",\"scheduled\"],\"actions\":" WB_WATCH_ACTIONS
            ",\"limits\":{\"count\":"
            "255,\"body_bytes\":8192,\"jobs_24h\":128,\"retention_s\":86400,\"geo_ttl_s\":180,\"candidate_ttl_s\":600,"
            "\"scan_points\":64,\"all_timeout_s\":900},\"registration_policy\":{\"min_interval_s\":%d,\"router_max_"
            "24h\":%d,"
            "\"member_rotate_min_s\":86400,\"builtin_bootstrap\":%s,\"fallback\":\"%s\"}}\n",
            p.interval, p.daily, p.builtin_bootstrap ? "true" : "false",
            p.external ? "allow_external_key" : "local_key_only");
    }
    else if (!strcmp(a->cmd, "warp-status"))
        rc = status(ctx);
    else if (!strcmp(a->cmd, "warp-job"))
        rc = perform(ctx, a, 1, NULL);
    else if (strcmp(a->cmd, "warp-action") || a->npos != 2)
        rc = err("invalid_argument");
    else {
        req = request(a->pos[1]);
        rc = !req || req->t != PKJ_OBJ ? err("invalid_argument") : perform(ctx, a, 0, req);
    }
    pkj_free(req);
    pkj_free(ctx);
    return rc;
}
