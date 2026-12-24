/* Журнал клиента `steer`: клиент пишет только человеку, и src/lib/log.c с его syslog и общей страницей
 * уровней ему не нужен — статическая программа выходила в полтора раза больше. */
#include <stdarg.h>
#include <stdio.h>
#include "log.h"

void log_write(unsigned where, const char *fmt, ...) {
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s steer: %s\n", (where & LL_MASK) <= LL_ERROR ? "ERROR" : "WARN", b);
}
