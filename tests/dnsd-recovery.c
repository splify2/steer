/* No ports or nft. Real fork/exec, table socket, SIGCHLD, retry timer and diag state.
 * The test is run from a disposable copy so the package pathname can disappear. */
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include "daemon.h"
#include "helpers.h"
#include "loop.h"
#include "state.h"
#include "table_ack.h"

static struct steerd d;
static pid_t registered;
static int fail_watch = 1, fail_table = 1, killed, saw_retry;
static int fail_nonblock;
int __real_fcntl(int, int, ...);
int __wrap_fcntl(int fd, int cmd, ...) {
    if (cmd == F_GETFL || cmd == F_GETFD) return __real_fcntl(fd, cmd);
    assert(cmd == F_SETFL || cmd == F_SETFD || cmd == F_DUPFD_CLOEXEC || cmd == F_DUPFD);
    va_list ap;
    va_start(ap, cmd);
    int val = va_arg(ap, int);
    va_end(ap);
    if (fail_nonblock && cmd == F_SETFL && (val & O_NONBLOCK)) {
        fail_nonblock = 0;
        errno = EIO;
        return -1;
    }
    return __real_fcntl(fd, cmd, val);
}
int __real_loop_child(struct loop *, pid_t, loop_child_cb, void *);
int __wrap_loop_child(struct loop *l, pid_t pid, loop_child_cb cb, void *arg) {
    if (fail_watch) { fail_watch = 0; return -1; }
    registered = pid;
    return __real_loop_child(l, pid, cb, arg);
}
FILE *__real_open_memstream(char **, size_t *);
FILE *__wrap_open_memstream(char **buf, size_t *n) {
    if (registered && fail_table) { fail_table = 0; errno = ENOMEM; return NULL; }
    return __real_open_memstream(buf, n);
}
static void observe(struct loop *l, struct loop_timer *t, void *arg) {
    (void)arg;
    enum dnsd_state st = supd_dnsd_state(d.sup);
    if (st == DNSD_RETRY && !fail_table) saw_retry = 1;
    if (st == DNSD_RUNNING) {
        if (registered != killed) assert(!fail_table && saw_retry);
        if (killed && registered != killed) {
            loop_stop(l, 0);
            return;
        }
        if (!killed) {
            killed = registered;
            assert(!kill(killed, SIGKILL));
            saw_retry = 0;
        }
    }
    loop_timer_set(t, 20);
}
/* A missing domain file rejects the very first snapshot. An upgrade must not
 * ask the serving orphan to exit in that case, nor start serving an empty table. */
int dnsd_main(int, char **, int (*)(pid_t));
static int deny_retirement(pid_t pid) { _exit(pid == 123 ? 42 : 43); }
static void check_cutover(const char *dir, int valid) {
    int p[2];
    assert(!pipe(p));
    char table[512];
    int n = valid ? snprintf(table, sizeof(table), "0\n") :
        snprintf(table, sizeof(table), "1\nbad|out|0|4|bad|%s/missing\n", dir);
    assert(n > 0 && n < (int)sizeof(table) && write(p[1], table, n) == n);
    close(p[1]);
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        char fd[20]; snprintf(fd, sizeof(fd), "%d", p[0]);
        char *av[] = {"--table-fd", fd, "--retire-orphan", "123", NULL};
        _exit(dnsd_main(4, av, deny_retirement));
    }
    close(p[0]);
    int status;
    assert(waitpid(pid, &status, 0) == pid && WIFEXITED(status));
    assert(WEXITSTATUS(status) == (valid ? 42 : 1));
}
int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "dnsd")) {
        char frame[128];
        if (read(3, frame, sizeof(frame)) <= 0) return 1;
        const unsigned char accepted[TABLE_ACK_SIZE] = {0,0,0,0,0,0,0,1,1};
        assert(write(3, accepted, sizeof(accepted)) == sizeof(accepted));
        /* Exit on parent close, even if a test assertion aborts. */
        while (read(3, frame, sizeof(frame)) > 0) {}
        return 0;
    }
    assert(argc == 2);
    alarm(45);
    steer_set_state_dir(argv[1]);
    check_cutover(argv[1], 0);
    check_cutover(argv[1], 1);
    static struct spec sp;
    d.sp = &sp;
    d.have = 1;
    assert((d.loop = loop_new()));
    fail_nonblock = 1;
    assert(supd_start(&d, &(struct supd_conf){0}));
    /* Таблица бывает больше буфера сокета. С блокирующей записью ребёнка
     * вообще не запускаем, отказ регистрации проверяем на следующей попытке. */
    assert(!fail_nonblock && fail_watch && supd_dnsd_state(d.sup) == DNSD_RETRY);
    assert(waitpid(-1, NULL, WNOHANG) < 0 && errno == ECHILD);
    char path[512];
    assert(snprintf(path, sizeof(path), "%s/steerd", argv[1]) < (int)sizeof(path));
    assert(!strcmp(path, argv[0]) && !unlink(path));  /* pathname cached by supd no longer names this engine */
    struct loop_timer *t = loop_timer_new(d.loop, observe, NULL);
    assert(t);
    loop_timer_set(t, 0);
    assert(!loop_run(d.loop));
    assert(!fail_watch);
    supd_stop(d.sup);
    loop_free(d.loop);
    puts("PASS dnsd: registration and initial-table faults, unlinked executable, crash and retry");
    return 0;
}
