/* Выходы fit и srs-read. При записи через временный файл старый остаётся на месте до rename. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "output_file.h"
#include "output_sync.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_STEER

/* realpath требует существования конечного файла. fit, как и fopen("w"),
 * создаёт его и по висячей ссылке. Относительный путь отсчитывается от самой ссылки. */
static char *missing_target(const char *path) {
    char *owned = NULL;
    for (int i = 0; ; i++) {
        char buf[PATH_MAX];
        ssize_t n = readlink(path, buf, sizeof(buf));
        if (n < 0) {
            if (errno == ENOENT && owned) return owned;
            break;
        }
        if (i == 40) { errno = ELOOP; break; }
        if (n == sizeof(buf)) { errno = ENAMETOOLONG; break; }
        buf[n] = 0;
        const char *slash = buf[0] == '/' ? NULL : strrchr(path, '/');
        char *next;
        if (asprintf(&next, "%.*s%s", slash ? (int)(slash + 1 - path) : 0, path, buf) < 0) break;
        free(owned);
        path = owned = next;
    }
    int error = errno;
    free(owned);
    errno = error;
    return NULL;
}

static int direct_output(struct output_file *out, const char *reason) {
    log_warn("fit: %s: %s, writing directly without atomic replace", out->name, reason);
    out->file = fopen(out->name, "w");
    return out->file ? 0 : -1;
}

int output_open(struct output_file *out, enum output_policy policy) {
    struct stat st;
    const char *target = out->name;
    int fd = -1;
    int found = lstat(target, &st);
    if (found == 0 && S_ISLNK(st.st_mode)) {
        /* В частности, /dev/stdout может указывать на канал через /proc/self/fd. */
        if (policy == OUTPUT_FIT && stat(target, &st) == 0 && !S_ISREG(st.st_mode))
            return direct_output(out, "not a regular file");
        out->resolved = realpath(target, NULL);
        if (!out->resolved && policy == OUTPUT_FIT && errno == ENOENT)
            out->resolved = missing_target(target);
        if (!out->resolved) return -1;
        target = out->resolved;
        found = lstat(target, &st);
    }
    out->target = target;
    if (found == 0) {
        if (!S_ISREG(st.st_mode)) {
            if (policy == OUTPUT_FIT) return direct_output(out, "not a regular file");
            if (!S_ISCHR(st.st_mode) && !S_ISFIFO(st.st_mode)) { errno = EINVAL; return -1; }
        }
        /* Не подменяем возможность писать в существующий файл правами на каталог. */
        fd = open(target, O_WRONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0 || fstat(fd, &out->previous) != 0) goto fail;
        if ((st.st_mode & S_IFMT) != (out->previous.st_mode & S_IFMT)) {
            errno = EINVAL;
            goto fail;
        }
        if (!S_ISREG(st.st_mode)) goto stream;
        out->existed = 1;
        out->mode = out->previous.st_mode & 0777;
        if (close(fd) != 0) return -1;
    } else {
        if (errno != ENOENT || (out->resolved && policy == OUTPUT_SRS)) return -1;
        mode_t mask = umask(0);
        umask(mask);
        out->mode = 0666 & ~mask;
    }
    const char *slash = strrchr(target, '/');
    int dir_len = slash ? (int)(slash + 1 - target) : 0;
    char *temp;
    if (asprintf(&temp, "%.*s.steer-%s.XXXXXX", dir_len, target, policy == OUTPUT_FIT ? "fit" : "srs") < 0)
        return -1;
    fd = mkstemp(temp);
    if (fd < 0) {
        int error = errno;
        free(temp);
        if (policy == OUTPUT_FIT) return direct_output(out, strerror(error));
        errno = error;
        return -1;
    }
    out->temp = temp;
stream:
    out->file = fdopen(fd, "w");
    if (out->file) return 0;
fail:
    if (fd >= 0) {
        int error = errno;
        close(fd);
        errno = error;
    }
    return -1;
}

/* Сброс/закрытие не скрывают отложенный отказ записи (например, ENOSPC). */
int output_close(struct output_file *out, int check) {
    FILE *file = out->file;
    if (!file) return 0;
    int error = 0;
    if (check) {
        if (fflush(file) != 0) error = errno;
        if (!error && ferror(file)) error = EIO;
        if (!error && out->name) {
            int fd = fileno(file);
            struct stat st;
            if (fstat(fd, &st) != 0) error = errno;
            if (!error && out->temp) {
                if (out->existed && (st.st_uid != out->previous.st_uid || st.st_gid != out->previous.st_gid) &&
                    fchown(fd, out->previous.st_uid, out->previous.st_gid) != 0)
                    error = errno;
                if (!error && fchmod(fd, out->mode) != 0) error = errno;
            }
            if (!error && S_ISREG(st.st_mode) && output_sync(fd) != 0) error = errno;
        }
    }
    if (out->name && fclose(file) != 0 && !error) error = errno;
    if (!check || !error) return 0;
    errno = error;
    return -1;
}

int output_publish(struct output_file *out) {
    if (!out->temp) return 0;
    if (rename(out->temp, out->target) != 0) return -1;
    /* Имя временного файла свободно. Оставляем в буфере только каталог. */
    char *slash = strrchr(out->temp, '/');
    if (slash) slash[1] = 0;
    out->published_dir = slash ? out->temp : ".";
    return 0;
}

int output_sync_dir(const char *dir) {
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    /* В каталог можно иметь право записи без права чтения. */
    if (fd < 0) return errno == EACCES ? 0 : -1;
    int error = 0;
    if (output_sync(fd) != 0 && errno != EINVAL && errno != EOPNOTSUPP) error = errno;
    if (close(fd) != 0 && !error) error = errno;
    if (!error) return 0;
    errno = error;
    return -1;
}

void output_dispose(struct output_file *out) {
    if (out->temp && !out->published_dir) unlink(out->temp);
    free(out->temp);
    free(out->resolved);
}
