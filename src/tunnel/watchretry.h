/* Recovery clocks: retry fast for small pools, without re-probing a large
 * subscription every two seconds. All times are monotonic milliseconds. */
#ifndef STEER_WATCHRETRY_H
#define STEER_WATCHRETRY_H
#include <stddef.h>
#include <stdint.h>

#define WATCH_RETRY_FIRST_MS 1000u
#define WATCH_RETRY_GAP_MS    250u
#define WATCH_RETRY_EVENT_MS 1000u

static inline uint64_t watch_retry_cap(size_t candidates) {
    return candidates <= 4 ? 2000u : 30000u;
}

static inline uint64_t watch_retry_next(uint64_t ms, size_t candidates) {
    uint64_t cap = watch_retry_cap(candidates);
    return ms >= cap / 2 ? cap : ms * 2;
}

static inline uint64_t watch_retry_due(uint64_t start, uint64_t end, uint64_t ms) {
    uint64_t earliest = end + WATCH_RETRY_GAP_MS, target = start + ms;
    return earliest > target ? earliest : target;
}
#endif
