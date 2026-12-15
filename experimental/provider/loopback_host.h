/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_LOOPBACK_HOST_H
#define STEER_LAB_LOOPBACK_HOST_H
#include <stddef.h>

struct loop;
struct steer_lab_runtime;

/* In-process configured host, without a CLI, control socket or signal handler.
 * The caller owns a fresh, dedicated loop and calls all runtime functions on
 * its owner thread. Creation may pump/stop that loop to unwind a failed
 * configuration; free the loop after failure or after destroying the host.
 * To stop from another thread, post to the owner via a caller-owned wakeup fd.
 * Stop initiates cancellation and returns the number of incomplete stream IOs
 * at that point. Run the loop until it returns, then destroy the runtime. */
struct steer_lab_runtime *steer_lab_runtime_create(struct loop *, const char *, size_t);
/* Owner-side observation of outstanding reads on established relays. */
unsigned steer_lab_runtime_pending_reads(const struct steer_lab_runtime *);
unsigned steer_lab_runtime_stop(struct steer_lab_runtime *);
void steer_lab_runtime_destroy(struct steer_lab_runtime *);

/* Shared disposable Linux lab host; vless=0 SOCKS5, vless=1 VLESS plain v0. */
int steer_lab_loopback_main(int argc, char **argv, int vless);
int steer_prototype_main(int argc, char **argv);
#endif
