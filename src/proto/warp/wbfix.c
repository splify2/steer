#define _GNU_SOURCE
#include "wbfix.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int wait_since(const struct wb_clock *anchor, const struct wb_clock *c, int wait) {
    int same = !memcmp(anchor->boot, c->boot, sizeof c->boot);
    int64_t dt = c->up - (same ? anchor->up : 0);
    if (dt < 0)
        dt = 0;
    return dt >= wait ? 0 : wait - (int)dt;
}
int wf_wait(const struct wf_state *s, const struct wb_clock *c) { return wait_since(&s->anchor, c, s->wait); }
int wf_key_wait(const struct wf_key *k, const struct wb_clock *c) {
    /* После трёх попыток — одна в сутки, без новой серии при перезапуске. */
    int delay = k->attempts >= WF_KEY_MAX ? WB_DAY : WF_KEY_INTERVAL;
    return k->anchor.boot[0] ? wait_since(&k->anchor, c, delay) : 0;
}
int wf_key_start(struct wf_key *k, const struct wb_clock *c) {
    if (!k->rejected || wf_key_wait(k, c)) return 0;
    k->anchor = *c;
    if (k->attempts < WF_KEY_MAX) k->attempts++;
    return k->attempts;
}
int wf_key_clear(struct wf_key *k) {
    int changed = k->rejected || k->attempts;
    k->rejected = k->attempts = 0; /* keep the minimum interval even across a successful repair */
    return changed;
}
int wf_reset(struct wf_state *s, const struct wf_policy *p, const struct wb_clock *c, int64_t wall, int down) {
    if (!s->dead && !s->attempts && !down)
        return 0;
    s->dead = down ? wall : 0;
    s->attempts = s->running = 0;
    s->wait = down ? p->delay : 0;
    s->anchor = *c;
    return 1;
}
int wf_observe(struct wf_state *s, const struct wf_policy *p, const struct wb_clock *c, int64_t wall, int healthy,
               int *streak) {
    if (healthy) {
        if (*streak < 2)
            (*streak)++;
        /* До первой попытки нужна непрерывная пауза отказа. */
        return !s->attempts || *streak >= 2 ? wf_reset(s, p, c, wall, 0) : 0;
    }
    *streak = 0;
    return s->dead ? 0 : wf_reset(s, p, c, wall, 1);
}
int wf_start(struct wf_state *s, const struct wf_policy *p, const struct wb_clock *c) {
    if (!s->dead || s->running || !p->max || wf_wait(s, c))
        return 0;
    s->anchor = *c;
    if (s->attempts < p->max) s->attempts++;
    s->wait = s->attempts >= p->max ? WB_DAY : p->delay;
    s->running = 1;
    return s->attempts;
}
void wf_event(struct wf_disk *d, int slot, int64_t wall, const char *code) {
    if (d->events < WF_LOG)
        d->events++;
    memmove(d->log + 1, d->log, (d->events - 1) * sizeof *d->log);
    d->log[0] = (struct wf_event){.at = wall, .slot = slot};
    snprintf(d->log[0].code, sizeof d->log[0].code, "%s", code);
}
static int trusted(int fd, int dir) {
    struct stat s;
    return !fstat(fd, &s) && s.st_uid == geteuid() && !(s.st_mode & 077) &&
           (dir ? S_ISDIR(s.st_mode) : S_ISREG(s.st_mode));
}
static int name(int dir, const char *out, char path[64]) {
    if (!trusted(dir, 1) || !out || !*out || strlen(out) > 31 ||
        strlen(out) != strspn(out, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_."))
        return -1;
    snprintf(path, 64, "%s.wfix", out);
    return 0;
}
static int code(const char s[32]) {
    return memchr(s, 0, 32) && strspn(s, "abcdefghijklmnopqrstuvwxyz_0123456789") == strlen(s);
}
int wf_load(int dir, const char *out, struct wf_disk *d) {
    char path[64];
    memset(d, 0, sizeof *d);
    d->version = WF_VERSION;
    if (name(dir, out, path))
        return -1;
    int f = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (f < 0)
        return errno == ENOENT ? 0 : -1;
    char extra;
    ssize_t n = trusted(f, 0) ? read(f, d, sizeof *d) : -1;
    int ok = ((n == (ssize_t)offsetof(struct wf_disk, key) && d->version == 1) ||
              (n == (ssize_t)sizeof *d && d->version == WF_VERSION)) && read(f, &extra, 1) == 0;
    close(f);
    if (!ok || d->events < 0 || d->events > WF_LOG)
        return -1;
    for (int i = 0; i < d->events; i++)
        if (!code(d->log[i].code) || d->log[i].slot < 1 || d->log[i].slot > 255)
            return -1;
    for (int i = 0; i < 255; i++) {
        struct wf_state *s = d->slot + i;
        struct wf_key *k = d->key + i;
        if (k->rejected < 0 || k->rejected > 1 || k->attempts < 0 || k->attempts > WF_KEY_MAX ||
            (k->attempts && (!k->rejected || !k->anchor.boot[0])) || k->anchor.up < 0)
            return -1;
        if (!code(s->result) || s->running < 0 || s->running > 1 || s->attempts < 0 || s->attempts > 4 || s->wait < 0 ||
            (s->wait > 10800 && s->wait != WB_DAY) || s->dead < 0 || s->anchor.up < 0)
            return -1;
    }
    d->version = WF_VERSION;
    return 0;
}
int wf_save(int dir, const char *out, const struct wf_disk *d) {
    char path[64], tmp[80];
    if (name(dir, out, path))
        return -1;
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    if (unlinkat(dir, tmp, 0) && errno != ENOENT)
        return -1;
    int f = openat(dir, tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (f < 0)
        return -1;
    int bad = write(f, d, sizeof *d) != sizeof *d || fsync(f);
    bad |= close(f) != 0;
    return bad || renameat(dir, tmp, dir, path) || fsync(dir) ? -1 : 0;
}
