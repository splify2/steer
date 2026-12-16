/* Обход /proc (src/lib/procscan.c): искомое в хвосте длинной командной строки находится.
 *
 * Раньше читались первые 511 байт командной строки, и `--qnum=N` в хвосте длинной (обработчик с
 * длинным списком путей) оставался невидимым: сторож и diag считали очередь без слушателя (I-525).
 * Дочерний процесс — sh с четырьмя тысячами байт заполнителя и --qnum=<номер> в самом конце; номер
 * свой у каждого запуска, чтобы искомое не нашлось в чужой командной строке (в том числе в той, что
 * запустила стенд). */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "procscan.h"
#include "unit.h"

/* Прерываем только чтение cmdline своего ребёнка, не полагаясь на порядок /proc. */
static char target[64];
ssize_t __real_read(int fd, void *buf, size_t n);
ssize_t __wrap_read(int fd, void *buf, size_t n) {
    if (*target) {
        char path[64], link[128];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
        ssize_t len = readlink(path, link, sizeof(link));
        if (len == (ssize_t)strlen(target) && !memcmp(link, target, (size_t)len)) {
            target[0] = 0;
            errno = EINTR;
            return -1;
        }
    }
    return __real_read(fd, buf, n);
}

static void dns_case(const char *exe, const char *cmd, const char *state, const char *extra, int expected) {
    int ready[2];
    if (pipe(ready)) exit(2);
    pid_t pid = fork();
    if (!pid) {
        close(ready[0]);
        if (dup2(ready[1], 1) < 0) _exit(126);
        execl("/proc/self/exe", exe, "--platform", "openwrt", cmd, "--state-dir", state, extra, (char *)NULL);
        _exit(127);
    }
    if (pid < 0) exit(2);
    close(ready[1]);
    char c;
    check("child exec", 1, read(ready[0], &c, 1));
    close(ready[0]);
    check(cmd, expected, proc_dnsd_find(state, "/default"));
    if (expected) {
        snprintf(target, sizeof(target), "/proc/%d/cmdline", (int)pid);
        check("чтение cmdline после сигнала", 1, proc_dnsd_find(state, "/default"));
        check("сигнал подставлен", 0, *target);
    }
    check("не чужой экземпляр", 0, proc_dnsd_find("/different-instance", "/default"));
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--platform")) {
        puts("ready"); fflush(stdout); pause(); return 0;
    }
    char state[64];
    snprintf(state, sizeof state, "/tmp/procscanmatch-%d", (int)getpid());
    dns_case("/usr/bin/steer", "dnsd", state, NULL, 1);
    dns_case("/usr/sbin/steerd", "dnsd", state, NULL, 1);
    dns_case("logger", "steer dnsd", state, NULL, 0);
    dns_case("steer", "dnsd-table", state, NULL, 0);
    dns_case("steer", "dnsd", state, "--selftest", 0);
    static char pad[4096 + 1];
    char want[64], prefix[64], other[64];
    int q = 10000 + (int)(getpid() % 50000);
    snprintf(want, sizeof(want), "--qnum=%d", q * 10 + 7);
    snprintf(prefix, sizeof(prefix), "--qnum=%d", q);
    snprintf(other, sizeof(other), "--qnum=%d", q * 10 + 8);
    memset(pad, 'x', sizeof(pad) - 1);
    pid_t pid = fork();
    if (pid == 0) {
        execlp("sh", "sh", "-c", "sleep 30", pad, want, (char *)NULL);
        _exit(127);
    }
    if (pid < 0) return 1;
    /* exec — не мгновенный: ждём, пока в /proc появится его командная строка. */
    int seen = 0;
    for (int i = 0; i < 200 && !seen; i++) {
        seen = proc_cmdline_find(want, 0);
        if (!seen) usleep(10000);
    }
    check("хвост длинной командной строки найден", 1, seen);
    check("… цифра за искомым: приставка номера с требованием конца не находится", 0,
          proc_cmdline_find(prefix, 1));
    check("… а без требования конца — находится", 1, proc_cmdline_find(prefix, 0));
    check("чужого нет", 0, proc_cmdline_find(other, 0));
    kill(pid, SIGTERM);
    waitpid(pid, NULL, 0);
    return unit_done("procscanmatch");
}
