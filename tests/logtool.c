/* Стенд журнала (src/lib/log.h) для tests/logmatch.py: исполняет слова argv по порядку.
 *
 *   e|w|i|d|t ТЕКСТ   строка ERROR, WARN, INFO, DEBUG или трасса (компонент failover)
 *   D ТЕКСТ           DEBUG компонента dnsd
 *   n ЧИСЛО           столько строк INFO «line N»; g ЧИСЛО — столько же DEBUG
 *   set УРОВНИ        log_set; get — напечатать log_get в stdout
 *   share             log_share (страница уровней детям)
 *   fork ТЕКСТ        строка INFO из ребёнка после fork
 *   run ПРОГРАММА ... ребёнок после exec: остаток argv до «;» — его слова
 *   wait              дождаться строки на stdin
 *   sleep МС, flush, syslog 0|1, cost
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "log.h"
#undef LOG_COMP
#define LOG_COMP LC_FAILOVER

static int g_evaluated;
static int touch(void) { return ++g_evaluated; }

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        const char *c = argv[i], *a = i + 1 < argc ? argv[i + 1] : "";
        if (!strcmp(c, "e")) { log_error("%s", a); i++; }
        else if (!strcmp(c, "w")) { log_warn("%s", a); i++; }
        else if (!strcmp(c, "i")) { log_info("%s", a); i++; }
        else if (!strcmp(c, "d")) { log_debug("%s", a); i++; }
        else if (!strcmp(c, "t")) { log_trace("%s", a); i++; }
        else if (!strcmp(c, "D")) { log_write(LOG_AT(LC_DNSD, LL_DEBUG), "%s", a); i++; }
        else if (!strcmp(c, "n")) { for (int k = 0; k < atoi(a); k++) log_info("line %d", k); i++; }
        else if (!strcmp(c, "g")) { for (int k = 0; k < atoi(a); k++) log_debug("line %d", k); i++; }
        else if (!strcmp(c, "set")) {
            char bad[64] = "";
            int rc = log_set(a, bad, sizeof(bad));
            if (rc) printf("bad %s\n", bad);
            fflush(stdout);
            i++;
        } else if (!strcmp(c, "get")) { char b[512]; printf("%s\n", log_get(b, sizeof(b))); fflush(stdout); }
        else if (!strcmp(c, "share")) log_share();
        else if (!strcmp(c, "fork")) {
            pid_t p = fork();
            if (!p) { log_info("%s", a); _exit(0); }
            waitpid(p, NULL, 0);
            i++;
        } else if (!strcmp(c, "run")) {
            char *v[64];
            int n = 0, k = i;
            v[n++] = argv[0];
            for (k = i + 1; k < argc && strcmp(argv[k], ";") && n < 63; k++) v[n++] = argv[k];
            v[n] = NULL;
            if (!fork()) { execv("/proc/self/exe", v); _exit(127); }
            i = k;
        } else if (!strcmp(c, "wait")) { char b[8]; if (!fgets(b, sizeof(b), stdin)) return 1; }
        else if (!strcmp(c, "reap")) { while (wait(NULL) > 0) {} }
        else if (!strcmp(c, "sleep")) { usleep((unsigned)atoi(a) * 1000u); i++; }
        else if (!strcmp(c, "flush")) printf("%d\n", log_flush());
        else if (!strcmp(c, "syslog")) { log_to_syslog(atoi(a)); i++; }
        else if (!strcmp(c, "cost")) {
            enum { N = 20000000 };
            double t = now();
            for (int k = 0; k < N; k++) log_debug("%d", touch());
            printf("%.3f %d\n", (now() - t) / N, g_evaluated);
        } else { fprintf(stderr, "logtool: %s?\n", c); return 2; }
    }
    return 0;
}
