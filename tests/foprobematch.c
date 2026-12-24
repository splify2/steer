/* Проба ICMP сторожа (src/daemon/foprobe.c) одним вызовом — для стенда tests/foprobe.sh.
 *
 *   foprobematch УСТРОЙСТВО АДРЕС-ИСТОЧНИКА ЦЕЛЬ СРОК-МС ЗАПРОСОВ
 *   foprobematch alive УСТРОЙСТВО АДРЕС-ИСТОЧНИКА
 *
 * Печатает `ok <мс>` или `fail <мс>` (мс — сколько длилась проба по CLOCK_MONOTONIC) и выходит с
 * 0 или 1. Сеть, потери и задержки ответов готовит стенд; здесь — только цикл событий и та же
 * foprobe_icmp, что зовёт проход (echo_next в foalive.c). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/wait.h>

#include "loop.h"
#include "foprobe.h"
#include "foalive.h"

static int g_ok = -1;
static int64_t g_t0;

static int no_child, reaped;
int __real_loop_child(struct loop *, pid_t, loop_child_cb, void *);
int __wrap_loop_child(struct loop *l, pid_t pid, loop_child_cb cb, void *arg) {
    return no_child ? -1 : __real_loop_child(l, pid, cb, arg);
}
pid_t __real_waitpid(pid_t, int *, int);
pid_t __wrap_waitpid(pid_t pid, int *st, int flags) {
    int status;
    pid_t res = __real_waitpid(pid, &status, flags);
    if (res > 0) {
        if (st) *st = status;
        if (no_child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) reaped++;
    }
    return res;
}

static void done(void *arg, int ok, int ms) {
    (void)ms;
    g_ok = ok;
    loop_stop(arg, 0);
}

static void alive_done(void *arg, int ok) { done(arg, ok, 0); }

/* alive УСТРОЙСТВО АДРЕС — вся проба прохода: эхо и HTTP (foalive.c). */
static int alive(const char *dev, const char *src) {
    struct loop *l = loop_new();
    if (!l) { perror("loop_new"); return 2; }
    int ok = 0;
    g_t0 = loop_now_ms();
    if (foalive_start(l, dev, src, alive_done, l, &ok)) loop_run(l);
    else g_ok = ok;
    printf("%s %lld\n", g_ok == 1 ? "ok" : "fail", (long long)(loop_now_ms() - g_t0));
    loop_free(l);
    return g_ok == 1 ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "alive")) return alive(argv[2], argv[3]);
    if (argc == 2 && !strcmp(argv[1], "no-child")) {
        struct loop *l = loop_new();
        if (!l) return 2;
        no_child = 1;
        int rc = 0;
        const char *args[] = { "sleep", "2", NULL };
        struct fospawn *p = fospawn_start(l, args, 50, NULL, NULL, &rc);
        loop_free(l);
        if (p || rc != -1 || reaped != 1) {
            fprintf(stderr, "команда без надзора: код %d, снято %d\n", rc, reaped);
            return 1;
        }
        puts("fospawn: отказ регистрации процесса — OK");
        return 0;
    }
    if (argc != 6) {
        fprintf(stderr, "usage: %s dev src host timeout_ms tries\n", argv[0]);
        return 2;
    }
    struct loop *l = loop_new();
    if (!l) { perror("loop_new"); return 2; }
    int ok = 0;
    g_t0 = loop_now_ms();
    struct foprobe *p = foprobe_icmp(l, argv[1], argv[2], argv[3], atoi(argv[4]), atoi(argv[5]),
                                     done, l, &ok);
    if (p) loop_run(l);
    else g_ok = ok;
    printf("%s %lld\n", g_ok == 1 ? "ok" : "fail", (long long)(loop_now_ms() - g_t0));
    loop_free(l);
    return g_ok == 1 ? 0 : 1;
}
