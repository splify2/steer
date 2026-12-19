#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "pkjson.h"
#include "wbbudget.h"
#include "wbregpolicy.h"
static int trusted(int fd, int dir) {
    struct stat s;
    return !fstat(fd, &s) && s.st_uid == geteuid() && !(s.st_mode & 022) &&
           (dir ? S_ISDIR(s.st_mode) : S_ISREG(s.st_mode));
}
/* pkj_get возвращает первое вхождение. У лимита и разрешения на
 * внешний ключ должно быть одно значение независимо от порядка. */
static int repeated(const struct pkj *o, const char *key) {
    int seen = 0;
    for (size_t i = 0; o && o->t == PKJ_OBJ && i < o->n; i++)
        if (!strcmp(o->k[i], key) && seen++) return 1;
    return 0;
}
static int limit(const struct pkj *o, const char *k, int min, int max, int *v) {
    const struct pkj *j = pkj_get(o, k);
    long n;
    if (!j)
        return 0;
    if (repeated(o, k) || pkj_long(j, &n) || n < min || n > max)
        return -1;
    *v = (int)n;
    return 0;
}
int wb_read_policy(const char *etc, struct wb_reg_policy *p) {
    /* Запас santa-atmo.ru с 2.7.7 включён по умолчанию: из России api.cloudflareclient.com недоступен,
     * и без него первичная регистрация AWG у части людей не проходила вовсе. */
    *p = (struct wb_reg_policy){.interval = WB_INTERVAL, .daily = WB_DAILY, .builtin_bootstrap = 1, .external = 1};
    if (!etc) return 0; /* warp-caps без каталога роутера показывает умолчания. */
    const char *base = getenv("STEER_PLUGINS_ETC");
    int custom = base && *base;
    int fd = open(custom ? base : etc, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? 0 : -1;
    const char *names[] = {"plugins", "conf", "warpbox", "settings.json"};
    for (int i = custom; i < 4; i++) {
        if (!trusted(fd, 1)) {
            close(fd);
            return -1;
        }
        int next = openat(fd, names[i], O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (i < 3 ? O_DIRECTORY : 0));
        int e = errno;
        close(fd);
        if (next < 0)
            return e == ENOENT ? 0 : -1;
        fd = next;
    }
    char buf[8193], why[100];
    ssize_t n = trusted(fd, 0) ? read(fd, buf, sizeof buf) : -1;
    close(fd);
    if (n <= 0 || (size_t)n >= sizeof buf)
        return -1;
    struct pkj *j = pkj_parse(buf, n, why, sizeof why);
    const struct pkj *o = pkj_get(j, "registration_policy");
    int day = WB_DAY;
    int rc = !j || j->t != PKJ_OBJ || (o && o->t != PKJ_OBJ) || repeated(j, "registration_policy") ||
             repeated(o, "fallback") || limit(o, "router_max_24h", 1, WB_DAILY, &p->daily) ||
             limit(o, "min_interval_s", WB_INTERVAL, WB_DAY, &p->interval) ||
             limit(o, "member_rotate_min_s", WB_DAY, WB_DAY, &day);
    const struct pkj *builtin = pkj_get(o, "builtin_bootstrap");
    if (builtin && (repeated(o, "builtin_bootstrap") || pkj_bool(builtin, &p->builtin_bootstrap)))
        rc = 1;
    if (pkj_get(o, "fallback")) {
        const char *v = pkj_str(pkj_get(o, "fallback"));
        if (v && !strcmp(v, "allow_external_key"))
            p->external = 1;
        else if (v && !strcmp(v, "local_key_only"))
            p->external = 0;
        else
            rc = 1;
    }
    pkj_free(j);
    return rc ? -1 : 0;
}
