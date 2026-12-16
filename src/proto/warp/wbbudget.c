#define _GNU_SOURCE
#include "wbbudget.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

int wb_clock_read(struct wb_clock *c) {
    struct timespec ts;
    int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, c->boot, 36);
    close(fd);
    c->boot[36] = 0;
    if (n != 36 || clock_gettime(CLOCK_BOOTTIME, &ts))
        return -1;
    c->up = ts.tv_sec;
    return 0;
}
static int trusted(int fd, int dir) {
    struct stat s;
    return fd >= 0 && !fstat(fd, &s) && s.st_uid == geteuid() && !(s.st_mode & (dir == 2 ? 022 : 077)) &&
           (dir ? S_ISDIR(s.st_mode) : S_ISREG(s.st_mode));
}
static int save(struct wb_budget *b) {
    /* Directory inode is the lock, not the replaced ledger. Reuse no stale temp inode. */
    if (unlinkat(b->dir, ".next", 0) && errno != ENOENT)
        return -1;
    int fd = openat(b->dir, ".next", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int bad = write(fd, &b->l, sizeof b->l) != (ssize_t)sizeof b->l || fsync(fd);
    bad |= close(fd) != 0;
    return bad || renameat(b->dir, ".next", b->dir, "ledger") || fsync(b->dir) ? -1 : 0;
}
static int advance(struct wb_ledger *l, const struct wb_clock *c) {
    if (c->up < 0 || strnlen(c->boot, sizeof c->boot) != 36)
        return -1;
    int same = !memcmp(l->anchor.boot, c->boot, 37);
    int64_t delta = c->up - (same ? l->anchor.up : 0);
    /* After reboot credit only the provable uptime. Wall/NTP never expires a ticket. */
    if (delta < 0 || l->logical > INT64_MAX - delta - WB_DAY)
        return -1;
    l->logical += delta;
    l->anchor = *c;
    return 0;
}
void wb_budget_end(struct wb_budget *b) {
    if (b->dir >= 0)
        close(b->dir);
    b->dir = -1;
}
const char *wb_budget_lock(struct wb_budget *b, const char *etc, const struct wb_clock *c) {
    memset(b, 0, sizeof *b);
    b->dir = -1;
    int parent = open(etc, O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
    if (!trusted(parent, 2) || (mkdirat(parent, "warp-registration", 0700) && errno != EEXIST))
        goto fail;
    b->dir = openat(parent, "warp-registration", O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
    if (!trusted(b->dir, 1) || fsync(parent))
        goto fail;
    close(parent);
    parent = -1;
    if (flock(b->dir, LOCK_EX | LOCK_NB)) {
        int busy = errno == EWOULDBLOCK;
        wb_budget_end(b);
        return busy ? "busy" : "io_error";
    }
    struct wb_ledger *l = &b->l;
    int fd = openat(b->dir, "ledger", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    char extra;
    if (fd < 0) {
        if (errno != ENOENT)
            goto fail;
        l->version = 1;
    } else {
        int ok = trusted(fd, 0) && read(fd, l, sizeof *l) == sizeof *l && read(fd, &extra, 1) == 0;
        close(fd);
        if (!ok || l->version != 1 || l->used > WB_DAILY || l->strikes > 4 || l->logical < 0 || l->until < 0 ||
            l->anchor.up < 0)
            goto fail;
    }
    if (advance(l, c))
        goto fail;
    return NULL;
fail:
    if (parent >= 0)
        close(parent);
    wb_budget_end(b);
    return "io_error";
}
static const char *budget_check(struct wb_budget *b, int create, const char *slot, int interval, int daily,
                                int64_t *wait, int reserve) {
    struct wb_ledger *l = &b->l;
    *wait = 0;
    if (slot && (!*slot || strlen(slot) >= sizeof b->l.tickets[0].slot))
        return "invalid_argument";
    int64_t now = l->logical, deadline = l->until;
    unsigned kept = 0;
    for (unsigned i = 0; i < l->used; i++) {
        struct wb_ticket t = l->tickets[i];
        if (t.at < 0 || t.at > now || !memchr(t.slot, 0, sizeof t.slot) || (i && t.at < l->tickets[i - 1].at))
            return "io_error";
        if (now - t.at >= WB_DAY)
            continue;
        l->tickets[kept++] = t;
        if (create && t.at + interval > deadline)
            deadline = t.at + interval;
        if (slot && !strcmp(slot, t.slot) && t.at + WB_DAY > deadline)
            deadline = t.at + WB_DAY;
    }
    l->used = kept;
    if (create && kept >= (unsigned)daily && l->tickets[kept - daily].at + WB_DAY > deadline)
        deadline = l->tickets[kept - daily].at + WB_DAY;
    if (deadline > now) {
        *wait = deadline - now;
        return "rate_limited";
    }
    /* Проверка или PATCH старой квитанции не меняют бюджет.
     * Новый ответ 429 и сброс серии ошибок записываются отдельно. */
    if (!reserve || !create)
        return NULL;
    struct wb_ticket *t = &l->tickets[l->used++];
    t->at = now;
    snprintf(t->slot, sizeof t->slot, "%s", slot ? slot : "");
    if (save(b))
        return "io_error";
    return NULL;
}
const char *wb_budget_admit(struct wb_budget *b, int create, const char *slot, int interval, int daily, int64_t *wait) {
    return budget_check(b, create, slot, interval, daily, wait, 1);
}
const char *wb_budget_peek(struct wb_budget *b, int create, const char *slot, int interval, int daily, int64_t *wait) {
    return budget_check(b, create, slot, interval, daily, wait, 0);
}
static int64_t retry(const char *s, time_t wall) {
    if (!s || !*s)
        return -1;
    if (strspn(s, "0123456789") == strlen(s)) {
        errno = 0;
        long long d = strtoll(s, NULL, 10);
        return errno == ERANGE ? INT64_MAX : d;
    }
    struct tm tm = {0};
    char *e = strptime(s, "%a, %d %b %Y %H:%M:%S GMT", &tm);
    if (!e || *e)
        return -1;
    time_t t = timegm(&tm);
    char canonical[64];
    if (t == (time_t)-1 || !strftime(canonical, sizeof canonical, "%a, %d %b %Y %H:%M:%S GMT", &tm) ||
        strcmp(canonical, s))
        return -1;
    return t > wall ? (int64_t)t - wall : 0;
}
int wb_budget_429(struct wb_budget *b, const struct wb_clock *c, const char *header, time_t wall) {
    static const int delay[] = {300, 900, 3600, 21600};
    if (advance(&b->l, c))
        return -1;
    int64_t d = retry(header, wall);
    if (d < 0)
        d = delay[b->l.strikes < 4 ? b->l.strikes : 3];
    if (b->l.strikes < 4)
        b->l.strikes++;
    if (d < WB_INTERVAL)
        d = WB_INTERVAL;
    /* Второй 429 от реле не сокращает Retry-After основного API. */
    int64_t until = d > INT64_MAX - b->l.logical ? INT64_MAX : b->l.logical + d;
    if (until > b->l.until) b->l.until = until;
    return save(b);
}
int wb_budget_success(struct wb_budget *b) {
    if (!b->l.strikes)
        return 0;
    b->l.strikes = 0;
    return save(b);
}
