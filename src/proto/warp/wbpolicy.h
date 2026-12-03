#ifndef STEER_WBPOLICY_H
#define STEER_WBPOLICY_H
#include "wbscan.h"
#include <strings.h>
#include <stdint.h>

static inline void wb_cc_normalize(char cc[3]) {
    for (int i = 0; i < 2; ++i) {
        if (cc[i] >= 'a' && cc[i] <= 'z') cc[i] -= 'a' - 'A';
        if (cc[i] < 'A' || cc[i] > 'Z') {
            cc[0] = 0;
            return;
        }
    }
}
static inline int wb_cc_has(const char (*list)[3], size_t n, const char *cc) {
    for (size_t i = 0; i < n; ++i)
        if (!strcasecmp(list[i], cc)) return 1;
    return 0;
}
/* -1: lacks evidence; 0: a known violation; 1: eligible. Never infer the exit
 * country from the colo. A forbidden known value wins over an unknown one. */
static inline int wb_geo_verdict(const struct wb_pt *p, const char (*only)[3], size_t no, const char (*exclude)[3],
                                 size_t nx, int64_t age) {
    if (age < 0 || age >= 180) return -1;
    if (wb_cc_has(exclude, nx, p->cc) || wb_cc_has(exclude, nx, p->seen) ||
        (no && p->seen[0] && !wb_cc_has(only, no, p->seen)))
        return 0;
    if (!p->warp || (no && !p->seen[0]) || (nx && (!p->seen[0] || !p->cc[0]))) return -1;
    return 1;
}
#endif
