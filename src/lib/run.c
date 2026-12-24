#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "monotime.h"
#include "run.h"
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_STEER

/* СРОК КОМАНДЫ. Сюда ходят nft, ip и tc из демона — из его единственного цикла событий: применение
 * спеки, сторож выходов, починка правил. Прежде run ждал ребёнка без срока, и nft, повисший на
 * netlink (ядро под нагрузкой, взаимная блокировка с чужим nft, отладчик), останавливал демон
 * целиком: сторож не ходил, помощники не поднимались, сокет управления не отвечал — до перезапуска
 * службы руками. Теперь у команды срок RUN_DEADLINE_MS: команды здесь короткие (самая долгая —
 * `nft -f` набора в десятки тысяч префиксов, секунды на медленном роутере), и вышедшая за минуту
 * уже не ответит. Просрочившая снимается SIGKILL вместе со своей группой процессов (`sh -c` с
 * детьми) и считается неудачей (-1): вызывающие и так разбирают отказ команды. STEER_RUN_DEADLINE_MS
 * — шов стенда (tests/runmatch.c).
 *
 * Ждать — по pidfd (ядро ≥ 5.3): проснуться ровно в миг выхода. Ядро без него — waitid с шагом
 * 20 мс; это только старые ядра Android, на роутере его нет. */
#define RUN_DEADLINE_MS 60000L

/* 1 — ребёнок вышел (не пожат), 0 — срок вышел, -1 — ребёнка уже нет. */
static int run_wait_exit(pid_t p, int64_t deadline) {
#ifdef SYS_pidfd_open
    int pfd = (int)syscall(SYS_pidfd_open, p, 0);
    if (pfd >= 0) {
        int r;
        for (;;) {
            int64_t left = deadline - steer_mono_ms();
            if (left <= 0) { r = 0; break; }
            struct pollfd q = { .fd = pfd, .events = POLLIN };
            int n = poll(&q, 1, left > 1000000L ? 1000000 : (int)left);
            if (n > 0) { r = (q.revents & POLLIN) ? 1 : -1; break; }
            if (n < 0 && errno != EINTR) { r = -1; break; }
        }
        close(pfd);
        if (r >= 0) return r;   /* При отказе poll тот же срок проверит waitid. */
    }
#endif
    for (;;) {
        siginfo_t si;
        memset(&si, 0, sizeof(si));
        if (waitid(P_PID, (id_t)p, &si, WEXITED | WNOHANG | WNOWAIT) == 0) {
            if (si.si_pid == p) return 1;
        } else if (errno == ECHILD) return -1;
        if (steer_mono_ms() >= deadline) return 0;
        struct timespec ts = { 0, 20 * 1000000L };
        nanosleep(&ts, NULL);
    }
}

int run(const char *const argv[]) {
    pid_t p = fork();
    if (p < 0) return -1;
    if (p == 0) {
        /* Своя группа процессов: по сроку снимается команда вместе с её детьми. */
        setpgid(0, 0);
        /* Both streams: `nft get element` prints the whole set on success, which
         * would otherwise land in the middle of explain's answer. */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull != 1 && devnull != 2) close(devnull);
        }
        /* SIG_IGN переживает execve: модульные команды выключают SIGPIPE (cli/modcmd.c), и без
         * сброса его унаследовали бы nft, ip и загрузчик подписок. */
        signal(SIGPIPE, SIG_DFL);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    setpgid(p, p);                        /* и здесь: kill(-p) не должен опередить setpgid ребёнка */
    long limit = RUN_DEADLINE_MS;
    const char *e = getenv("STEER_RUN_DEADLINE_MS");
    if (e) {
        long ms = strtol(e, NULL, 10);
        if (ms > 0) limit = ms;
    }
    int ready = run_wait_exit(p, steer_mono_after(steer_mono_ms(), limit));
    if (ready < 0) return -1;
    int late = !ready;
    if (late) {
        kill(-p, SIGKILL);
        kill(p, SIGKILL);
        log_warn("command %s did not finish in %ld s, killed", argv[0], limit / 1000 + (limit % 1000 != 0));
    }
    int st;
    while (waitpid(p, &st, 0) < 0)
        if (errno != EINTR) return -1;
    if (late) return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

int run_quiet(const char *const argv[]) { return run(argv); }
