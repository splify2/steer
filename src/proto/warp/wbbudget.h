/* Router-wide create/enrollment lock. Not under the instance state or output cache. */
#ifndef STEER_WBBUDGET_H
#define STEER_WBBUDGET_H
#include <stdint.h>
#include <time.h>
#define WB_DAY 86400
#define WB_INTERVAL 120
#define WB_DAILY 12
struct wb_clock {
    char boot[37];
    int64_t up;
};
struct wb_ticket {
    int64_t at;
    char slot[32];
};
struct wb_ledger {
    uint32_t version, used, strikes;
    struct wb_clock anchor;
    int64_t logical, until;
    struct wb_ticket tickets[WB_DAILY];
};
struct wb_budget {
    int dir;
    struct wb_ledger l;
};
int wb_clock_read(struct wb_clock *c);
/* etc is the platform's router-wide etc, never the spec/CLI state-dir. A NULL
 * slot is a create, nonempty slot a rotation. An enrollment does not spend a create. */
const char *wb_budget_lock(struct wb_budget *b, const char *etc, const struct wb_clock *c);
const char *wb_budget_admit(struct wb_budget *b, int create, const char *slot, int interval, int daily, int64_t *wait);
const char *wb_budget_peek(struct wb_budget *, int, const char *, int, int, int64_t *);
int wb_budget_429(struct wb_budget *b, const struct wb_clock *c, const char *header, time_t wall);
int wb_budget_success(struct wb_budget *b);
void wb_budget_end(struct wb_budget *b);
#endif
