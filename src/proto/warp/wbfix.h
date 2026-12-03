#ifndef STEER_WBFIX_H
#define STEER_WBFIX_H
#include "wbbudget.h"
#define WF_LOG 20
struct wf_policy {
    int delay, max, rotate;
};
struct wf_state {
    int64_t dead;
    struct wb_clock anchor;
    int wait, attempts, running;
    char result[32];
};
struct wf_event {
    int64_t at;
    int slot;
    char code[32];
};
struct wf_disk {
    unsigned version;
    int events;
    struct wf_event log[WF_LOG];
    struct wf_state slot[255];
};
/* Clock of last durable transition, not wall time, defines the delay. */
int wf_wait(const struct wf_state *, const struct wb_clock *);
int wf_observe(struct wf_state *, const struct wf_policy *, const struct wb_clock *, int64_t wall, int healthy,
               int *streak);
int wf_reset(struct wf_state *, const struct wf_policy *, const struct wb_clock *, int64_t wall, int down);
int wf_start(struct wf_state *, const struct wf_policy *, const struct wb_clock *);
void wf_event(struct wf_disk *, int slot, int64_t wall, const char *code);
int wf_load(int dir, const char *out, struct wf_disk *);
int wf_save(int dir, const char *out, const struct wf_disk *);
#endif
