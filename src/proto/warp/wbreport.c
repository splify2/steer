#define _GNU_SOURCE
#include "wbtask.h"
#include <fcntl.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
/* Atomic owner -> reader handoff. The marker lock is released AFTER this rename. */
int wb_finish_report(const struct wb_work *w, const char *state, const char *err, const struct wb_candidates *scan) {
    char path[96], tmp[104];
    snprintf(path, sizeof path, ":result-%s@%s", w->t.out, w->t.id);
    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    int fd = openat(w->dir, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlinkat(w->dir, tmp, 0);
        return -1;
    }
    long long at = time(NULL);
    fprintf(f, "{\"state\":\"%s\",\"updated_at\":%lld,\"finished_at\":%lld,\"scan\":", state, at, at);
    if (scan)
        wb_candidates_json(f, scan);
    else
        fputs("null", f);
    fprintf(f,
            ",\"results\":[{\"member\":%d,\"state\":\"%s\",\"old_preserved\":true,\"old_endpoint\":null,\"new_"
            "endpoint\":null,\"error\":",
            w->t.slot, err ? "failed" : "unchanged");
    if (err)
        fprintf(f, "{\"code\":\"%s\",\"message\":\"%s\",\"args\":{},\"retry_after_s\":null}", err, err);
    else
        fputs("null", f);
    fputs("}]}", f);
    int bad = ferror(f) || fflush(f) || fsync(fd);
    bad |= fclose(f) != 0;
    if (bad || renameat(w->dir, tmp, w->dir, path)) {
        unlinkat(w->dir, tmp, 0);
        return -1;
    }
    return fsync(w->dir);
}
