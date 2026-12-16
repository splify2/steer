/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_IOCP_STREAM_H
#define STEER_IOCP_STREAM_H
#include <winsock2.h>
#include <steer/draft/stream_backend_v1.h>
#include "buffers.h"

/* One serialized owner, one private completion port. WSAStartup and the
 * buffer host outlive the port. No callbacks from submit/cancel/close. */
struct steer_iocp;
struct steer_iocp *steer_iocp_create(struct steer_pv1_host *, uint32_t streams,
                                    uint32_t operations, uint64_t bytes);
struct steer_pv1_error steer_iocp_destroy(struct steer_iocp *);
/* Takes a connected, exclusively owned, overlapped TCP socket only on success.
 * No SO_LINGER, pending reads, completion association or suppressed completion packets. */
struct steer_pv1_error steer_iocp_adopt(struct steer_iocp *, SOCKET,
                                       struct steer_pv1_stream_ref *);
/* Returns 1 for one delivered operation, 0 at timeout, -1 on dispatcher failure. */
int steer_iocp_dispatch(struct steer_iocp *, DWORD timeout_ms);
#endif
