/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_TLS_H
#define STEER_LAB_TLS_H
#include <stdint.h>
struct steer_lab_tls_server;
struct steer_lab_tls;
struct steer_pv1_stream;
/* Lab listener only. The native stream owns the fd and the TLS session.
 * The loop shard owns the immutable server until every stream has closed. */
struct steer_lab_tls_server *steer_lab_tls_server_create(const char *cert, const char *key);
void steer_lab_tls_server_free(struct steer_lab_tls_server *);
int steer_lab_stream_tls(struct steer_pv1_stream *, struct steer_lab_tls_server *);
/* Install the flow after the VLESS header. Compact any already-read
 * payload in place, before submitting the first relay operation. */
int steer_lab_stream_vision(struct steer_pv1_stream *, const uint8_t uuid[16], uint8_t *, uint32_t *);
int steer_lab_tls_vision(struct steer_lab_tls *, const uint8_t uuid[16], uint8_t *, uint32_t *);
struct steer_lab_tls *steer_lab_tls_open(struct steer_lab_tls_server *, int fd);
void steer_lab_tls_close(struct steer_lab_tls *);
int steer_lab_tls_pending(const struct steer_lab_tls *);
int steer_lab_tls_shutdown(struct steer_lab_tls *);
/* Non-negative byte count, -1 with new readiness interest, or -1 with
 * zero interest for a fatal error. Unauthenticated TCP EOF is an error. */
int steer_lab_tls_io(struct steer_lab_tls *, int writing, uint8_t *, uint32_t, uint32_t *interest);
#endif
