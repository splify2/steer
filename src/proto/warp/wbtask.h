#ifndef STEER_WBTASK_H
#define STEER_WBTASK_H
#include "wbcandidate.h"
/* Private local owner messages. The request travels on the reply socket so a
 * stale datagram from an old job can never acknowledge this one. */
enum wb_action { WB_RESET, WB_SCAN, WB_APPLY, WB_UNPIN, WB_REPICK, WB_RESTART, WB_ROTATE };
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
int wb_finish_report(const struct wb_work *work, const char *state, const char *err, const struct wb_candidates *scan);
#endif
