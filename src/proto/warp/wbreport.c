#define _GNU_SOURCE
#include "jsonw.h"
#include "wbtask.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
/* Atomic owner -> reader handoff. The marker lock is released AFTER this
 * rename. */
static int finish(const struct wb_work *w, const char *state, const struct wb_row *rows, int n,
                  const struct wb_candidates *scan) {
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
    fputs(",\"results\":[", f);
    for (int k = 0; k < n; k++) {
        const struct wb_row *r = rows + k;
        fprintf(f, "%s{\"member\":%d,\"state\":\"%s\",\"old_preserved\":%s", k ? "," : "", r->slot, r->state,
                r->preserved < 0 ? "null"
                : r->preserved   ? "true"
                                 : "false");
        for (int i = 0; i < 2; i++) {
            const char *ip = i ? r->new_ip : r->old_ip;
            unsigned port = i ? r->new_port : r->old_port;
            fprintf(f, ",\"%s_endpoint\":", i ? "new" : "old");
            if (*ip && port) {
                fputs("{\"ip\":", f);
                jsonw_str(f, ip);
                fprintf(f, ",\"port\":%u}", port);
            } else
                fputs("null", f);
        }
        fputs(",\"error\":", f);
        if (r->error)
            fprintf(f,
                    "{\"code\":\"%s\",\"message\":\"%s\",\"args\":{},\"retry_after_"
                    "s\":null}",
                    r->error, r->error);
        else
            fputs("null", f);
        fputc('}', f);
    }
    fputs("]}", f);
    int bad = ferror(f) || fflush(f) || fsync(fd);
    bad |= fclose(f) != 0;
    if (bad || renameat(w->dir, tmp, w->dir, path)) {
        unlinkat(w->dir, tmp, 0);
        return -1;
    }
    return fsync(w->dir);
}

int wb_finish_report(const struct wb_work *w, const char *state, const char *err, const struct wb_candidates *scan) {
    struct wb_row r = {.slot = w->t.slot, .preserved = 1, .state = err ? "failed" : "unchanged", .error = err};
    return finish(w, state, &r, 1, scan);
}
int wb_rows_report(const struct wb_work *w, const struct wb_row *rows, int n) {
    int ok = 0;
    for (int i = 0; i < n; i++)
        ok += !rows[i].error;
    return finish(w, ok == n ? "succeeded" : ok ? "partial" : "failed", rows, n, NULL);
}
