#define _GNU_SOURCE
#include "wbfix.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int wf_wait(const struct wf_state *s, const struct wb_clock *c) {
    int same = !memcmp(s->anchor.boot, c->boot, sizeof c->boot);
    int64_t dt = c->up - (same ? s->anchor.up : 0);
    if (dt < 0)
        dt = 0;
    return dt >= s->wait ? 0 : s->wait - (int)dt;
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
        return *streak >= 2 ? wf_reset(s, p, c, wall, 0) : 0;
    }
    *streak = 0;
    return s->dead ? 0 : wf_reset(s, p, c, wall, 1);
}
int wf_start(struct wf_state *s, const struct wf_policy *p, const struct wb_clock *c) {
    if (!s->dead || s->running || s->attempts >= p->max || wf_wait(s, c))
        return 0;
    s->anchor = *c;
    s->wait = p->delay;
    s->running = 1;
    return ++s->attempts;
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
    d->version = 1;
    if (name(dir, out, path))
        return -1;
    int f = openat(dir, path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (f < 0)
        return errno == ENOENT ? 0 : -1;
    char extra;
    int ok = trusted(f, 0) && read(f, d, sizeof *d) == sizeof *d && read(f, &extra, 1) == 0;
    close(f);
    if (!ok || d->version != 1 || d->events < 0 || d->events > WF_LOG)
        return -1;
    for (int i = 0; i < d->events; i++)
        if (!code(d->log[i].code) || d->log[i].slot < 1 || d->log[i].slot > 255)
            return -1;
    for (int i = 0; i < 255; i++) {
        struct wf_state *s = d->slot + i;
        if (!code(s->result) || s->running < 0 || s->running > 1 || s->attempts < 0 || s->attempts > 4 || s->wait < 0 ||
            s->wait > 10800 || s->dead < 0 || s->anchor.up < 0)
            return -1;
    }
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
