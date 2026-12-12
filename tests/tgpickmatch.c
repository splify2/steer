/* Жизненный цикл фоновых проб tgws. Ни потоков, ни процессов, ни сети:
 * запускаем функцию потока синхронно и меняем сценарий на каждой паузе. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <pthread.h>
#include <setjmp.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#include "unit.h"
#include "plugkit.h"
#include "tgws.h"

static int round_no, launched, collected, calls, maps, tick;
static jmp_buf finish;

int tgws_serve(const struct tgws_opts *o) { (void)o; return 0; }
int tgws_probe(const struct tgws_opts *o, int dc, int media, int direct, int timeout) {
    (void)o; (void)dc; (void)media; (void)direct; (void)timeout;
    abort();
}
int tgws_route_pick(const char *const *v, size_t n) {
    (void)v;
    maps++;
    check("полная карта пяти ДЦ", 10, (long)n);
    return 0;
}

int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*run)(void *), void *ctx) {
    (void)thread; (void)attr;
    if (round_no < 0) { errno = 0; return EAGAIN; }
    if (!setjmp(finish)) run(ctx);
    return 0;
}

unsigned __wrap_sleep(unsigned seconds) {
    (void)seconds;
    if (round_no == 1) check("после EINTR дождались всех начатых проб", launched, collected);
    if (round_no == 2) check("потеря статуса не публикует часть карты", 0, maps);
    if (round_no == 3) check("нормальный проход публикует карту", 1, maps);
    if (round_no == 4) {
        check("без перенаправления запуск запрещён", 0, launched);
        longjmp(finish, 1);
    }
    round_no++;
    launched = collected = calls = tick = 0;
    return 0;
}

int __wrap_clock_gettime(clockid_t id, struct timespec *ts) {
    if (id != CLOCK_MONOTONIC) abort();
    /* На ILP32 пересекаем предел long в миллисекундах. На LP64 аналогичную
     * границу проверяем под UBSan, если time_t её вмещает. */
    int64_t at = sizeof(time_t) == 8 && sizeof(long) == 8 ? INT64_MAX : INT32_MAX;
    ts->tv_sec = (time_t)(at / 1000 + (tick++ > 0));
    ts->tv_nsec = 0;
    return 0;
}

int __wrap_posix_spawn_file_actions_addopen(posix_spawn_file_actions_t *fa, int fd,
                                            const char *path, int flags, mode_t mode) {
    (void)fa; (void)fd; (void)path; (void)flags; (void)mode;
    return round_no == 4 ? ENOMEM : 0;
}

int __wrap_posix_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *fa,
                       const posix_spawnattr_t *attr, char *const av[], char *const env[]) {
    (void)path; (void)fa; (void)attr; (void)av; (void)env;
    if (round_no == 1 && launched == 3) return EAGAIN;
    *pid = ++launched;
    return 0;
}

pid_t __wrap_waitpid(pid_t pid, int *st, int flags) {
    (void)pid; (void)flags;
    if (round_no == 1 && !calls++) { errno = EINTR; return -1; }
    if ((round_no == 2 && collected) || collected == launched) { errno = ECHILD; return -1; }
    if (st) *st = 0;
    return ++collected;
}

int main(void) {
    const struct pk_prog *prog = pk_prog_find("tgws");
    if (!prog || !prog->n) return 2;
    struct pk_out out = {0};
    struct pk_args a = { .out = &out };
    FILE *log = tmpfile();
    int saved = dup(2);
    if (!log || saved < 0 || dup2(fileno(log), 2) < 0) return 2;
    round_no = -1;
    prog->cmds[0].run(&a);
    fflush(stderr);
    if (dup2(saved, 2) < 0) return 2;
    close(saved);
    rewind(log);
    char line[512];
    check("причина отказа потока взята из pthread_create", 1,
          fgets(line, sizeof(line), log) && strstr(line, strerror(EAGAIN)));
    fclose(log);
    round_no = 0;
    prog->cmds[0].run(&a);
    return unit_done("tgpickmatch");
}
