#ifndef STEER_WBTASK_H
#define STEER_WBTASK_H
#include "wbcandidate.h"
/* Private local owner messages. The request travels on the reply socket so a
 * stale datagram from an old job can never acknowledge this one. */
enum wb_action { WB_RESET, WB_SCAN, WB_APPLY, WB_UNPIN, WB_REPICK, WB_RESTART, WB_ROTATE };
#define WB_OWNER_DRAIN_MS 9500
#define WB_OWNER_ACK_MS 11000
#define WB_CANCEL_OWNER "cancelled_by_owner"
static inline const char *wb_action_name(int a) {
    static const char *const names[] = {"repair_reset", "scan",    "apply_candidate", "unpin",
                                        "repick",       "restart", "rotate"};
    return a >= 0 && a <= WB_ROTATE ? names[a] : "unknown";
}
enum { WB_IMPROVE = 1, WB_ALLOW_UNPIN = 2, WB_PIN_REQUEST = 4, WB_MATCH_COUNTRY = 8 /* internal repick only */ };
struct wb_row {
    char detail[256];
    int slot, preserved;
    int64_t retry;
    const char *state, *error, *message;
    char old_ip[48], new_ip[48];
    unsigned old_port, new_port;
};
struct wb_task {
    char rev[33], id[33], out[32], candidate[33];
    int act, slot, n, flags, selected;
};
struct wb_work {
    struct wb_task t;
    int dir, active;
};
int wb_dispatch(int fd, int lease, const struct wb_work *work);
int wb_take(int peer, struct wb_work *work, int *slot);
int wb_finish_report(const struct wb_work *work, const char *state, const char *err, const struct wb_candidates *scan, int64_t retry);
int wb_checkpoint(const struct wb_work *, const struct wb_row *, int);
void wb_work_phase(const struct wb_work *, int, const char *);
int wb_rows_report(const struct wb_work *, const struct wb_row *, int);
#endif
