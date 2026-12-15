/* The helper has already authenticated. Netlink debounce must not postpone
 * that signal, restart an active probe, or bypass a disabled/held watch. */
#include "watchd.h"
#include "loop.h"
#include "daemon.h"
#include "unit.h"
struct watchd *watchd_fixture(int, int, int);
void watchd_fixture_network_event(struct watchd *);
void watchd_fixture_complete(struct watchd *);
static long deadline = -1;
void loop_timer_set(struct loop_timer *t, long ms) { (void)t; deadline = ms; }
void loop_timer_stop(struct loop_timer *t) { (void)t; deadline = -1; }
int main(void) {
    struct watchd *w = watchd_fixture(1, 0, 0);
    watchd_fixture_network_event(w);
    check("network settles before checking", WATCH_SETTLE_S * 1000, deadline);
    watchd_helper_ready(w); check("confirmed health expedites pending timer", 0, deadline);
    watchd_fixture_network_event(w); check("netlink cannot postpone health", 0, deadline);
    w = watchd_fixture(1, 0, 1); deadline = -1;
    watchd_helper_ready(w); watchd_fixture_network_event(w);
    check("do not interrupt running probe", -1, deadline);
    watchd_fixture_complete(w); check("one immediate follow-up after completion", 0, deadline);
    deadline = -1; watchd_helper_ready(watchd_fixture(1, 1, 0)); check("hold respected", -1, deadline);
    watchd_helper_ready(watchd_fixture(0, 0, 0)); check("disabled watch respected", -1, deadline);
    return unit_done("watchreadymatch");
}
