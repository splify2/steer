/* The helper has already authenticated. Netlink debounce must not postpone
 * that signal, restart an active probe, or bypass a disabled/held watch. */
#include "../src/daemon/watchd.c"
#include <assert.h>
static long deadline = -1;
void loop_timer_set(struct loop_timer *t, long ms) { (void)t; deadline = ms; }
void loop_timer_stop(struct loop_timer *t) { (void)t; deadline = -1; }
int main(void) {
    struct watchd w = {.on=1};
    watchd_settle(&w); assert(deadline == WATCH_SETTLE_S * 1000);
    watchd_helper_ready(&w); assert(deadline == 0);
    watchd_settle(&w); assert(deadline == 0);
    w.settling = 0; deadline = -1; w.run = (void *)&w;
    watchd_helper_ready(&w); w.pending |= WATCH_PENDING_SETTLE;
    assert(deadline == -1 && w.run == (void *)&w);
    w.run = NULL; watchd_schedule_next(&w); assert(!w.pending && deadline == 0);
    deadline = -1; w.hold = 1; watchd_helper_ready(&w); assert(deadline == -1);
    w.hold = w.on = 0; watchd_helper_ready(&w); assert(deadline == -1);
    puts("watchreadymatch: ok");
}
