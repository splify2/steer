#ifndef STEER_WBPOLICY_H
#define STEER_WBPOLICY_H
#include "wbscan.h"
#include <string.h>
#include <strings.h>
#include <stdint.h>

#define WB_KEY_REJECTED "key_rejected"
#define WB_KEY_REJECTED_MSG "Нет рукопожатия WARP. Проверьте сеть и доступность точек через steer warp-scan."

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
/* Если запрошена только RU, это штатная цель. Исключение из запрета
 * действует только для candidate_only без списка разрешённых стран. */
static inline int wb_ru_reserve(const char (*only)[3], size_t no, const char (*exclude)[3], size_t nx, int soft) {
    if (no && (no == 1 || !wb_cc_has(only, no, "RU"))) return 0;
    return !wb_cc_has(exclude, nx, "RU") || (soft && !no);
}

/* Known colo IDs from ZM; HEL is the confirmed Finnish colo. Other
 * countries need meta evidence from the same colo, never trace loc. */
static inline const char *wb_colo_country(const struct wb_pt *p) {
    static const char *const ru[] = {"DME", "SVX", "LED", "KJA", "REN", "OVB", "KZN", "AER", "VVO"};
    for (size_t i = 0; i < sizeof ru / sizeof *ru; ++i)
        if (!strcmp(p->colo, ru[i])) return "RU";
    if (!strcmp(p->colo, "HEL")) return "FI";
    return p->cc;
}

/* -1: lacks evidence; 0: a known violation; 1: eligible. */
static inline int wb_geo_verdict(const struct wb_pt *p, const char (*only)[3], size_t no, const char (*exclude)[3],
                                 size_t nx, int64_t age) {
    if (age < 0 || age >= 180) return -1;
    const char *cc = wb_colo_country(p);
    if (*cc && (wb_cc_has(exclude, nx, cc) || (no && !wb_cc_has(only, no, cc)))) return 0;
    if (!p->warp || ((no || nx) && !*cc)) return -1;
    return 1;
}

/* Only a known, non-excluded exit country gets a tie-breaking advantage. */
static inline int wb_seen_rank(const struct wb_pt *p, const char (*exclude)[3], size_t nx) {
    return nx && *p->seen && !wb_cc_has(exclude, nx, p->seen) ? 0 : 1;
}
#define WB_COUNTRY_MISS "no_candidate_country"
#define WB_COUNTRY_MISS_MSG "точки отвечают, но ни одна не проходит фильтр стран колоний"
#define WB_COUNTRY_RESERVE "ru_colo_fallback"
#define WB_COUNTRY_RESERVE_MSG "зарубежная точка не найдена, оставляем российские колонии в резерве — блокировки через них не снимаются"
#endif
