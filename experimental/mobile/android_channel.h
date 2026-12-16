/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_ANDROID_CHANNEL_H
#define STEER_ANDROID_CHANNEL_H
#include "awgfd.h"
#include "xsfd.h"

struct steer_android_channel;
/* The host keeps its nonblocking packet fd. The callback follows VpnService's
 * boolean convention: exactly 1 means protected. It never closes the socket.
 * The application context and worker threads must outlive any callback. */
typedef int (*steer_android_protect_fn)(void *, int socket_fd);
struct steer_android_channel *steer_android_create(int packet_fd, steer_android_protect_fn, void *);
/* Exactly one selected endpoint per lifetime. Pass its options unchanged to
 * the provider. A fresh Android grant always creates a fresh channel. */
int steer_android_awg(struct steer_android_channel *, struct awg_fd_options *);
int steer_android_xs(struct steer_android_channel *, struct xs_fd_options *);
/* Thread-safe and idempotent, including onRevoke during protect. */
int steer_android_revoke(struct steer_android_channel *);
/* After provider return and worker join, clear options before destroy.
 * Caller must serialize final destruction against further onRevoke calls. */
int steer_android_joined(struct steer_android_channel *);
int steer_android_destroy(struct steer_android_channel *);
#endif
