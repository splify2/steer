/* Private to auto selection in packaged helpers. Never pass probe text to down. */
#ifndef STEER_POOLSTART_H
#define STEER_POOLSTART_H
#include <stddef.h>
#include <stdio.h>
#include "evline.h"

/* One startup race per helper process. Its workers (including late losers) may
 * outlive the caller's stack. Read counts only on -1, when every probe returned;
 * on_fail may still be running then, so count the probe itself, not the logger. */
/* The race allocates its context/ID copy before the first on_start. Only the
 * coordinator changes phase; a worker never writes it. No net1 ABI change. */
enum pool_start_phase { POOL_START_PREPARE, POOL_START_LAUNCH };
struct pool_start_checks { size_t checked; enum pool_start_phase phase; };
static inline void pool_start_check(struct pool_start_checks *s) {
    __atomic_fetch_add(&s->checked, 1, __ATOMIC_RELAXED);
}

/* No pointers to remote text, addresses, names or even the race's why here.
 * Valid, unescaped UTF-8 plus decimal digits. 3 digits/byte bounds size_t.
 * Fits both the event (including framing) and the daemon's 200-byte reason. */
#define POOL_START_REASON_CAP 160
static inline const char *pool_start_down(const struct pool_start_checks *s, size_t total,
                                         char buf[static POOL_START_REASON_CAP]) {
    const size_t k = __atomic_load_n(&s->checked, __ATOMIC_RELAXED);
    if (!total) return "нет узлов для проверки";
    if (k == total) return "ни один узел подписки не отвечает";
    if (s->phase == POOL_START_PREPARE) {
        snprintf(buf, POOL_START_REASON_CAP, "нет памяти для начала проверок: 0 из %zu", total);
    } else {
        snprintf(buf, POOL_START_REASON_CAP, "не удалось запустить проверку: проверены %zu из %zu", k, total);
    }
    return buf;
}
_Static_assert(sizeof("не удалось запустить проверку: проверены  из ") + 6*sizeof(size_t) <= POOL_START_REASON_CAP,
               "complete UTF-8 diagnostic");
_Static_assert(POOL_START_REASON_CAP + sizeof("{\"ev\":\"down\",\"why\":\"\"}\n") <= EVLINE_LINE_MAX,
               "atomic down frame");
#endif
