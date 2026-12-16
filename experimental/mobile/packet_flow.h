/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_PACKET_FLOW_H
#define STEER_PACKET_FLOW_H
#include <stddef.h>
#include <stdint.h>

/* Experimental packetFlow boundary. All calls are serialized on one owner.
 * Copy packet bytes before handing them to an asynchronous consumer. */
#define STEER_MOBILE_BATCH 32u
#define STEER_MOBILE_MTU 2048u
struct steer_mobile_packet {
    const uint8_t *bytes;
    size_t length;
    int family; /* AF_INET or AF_INET6 in host byte order on the target */
};
struct steer_packet_flow;
enum steer_packet_result {
    STEER_PACKET_OK,
    STEER_PACKET_STALE,
    STEER_PACKET_BUSY,
    STEER_PACKET_INVALID,
    STEER_PACKET_FAILED
};
struct steer_packet_flow *steer_packet_flow_create(size_t mtu);
size_t steer_packet_flow_bytes(void);
/* Start only after tunnel settings are accepted. A stopped object can be
 * restarted. Tokens never repeat. Late callbacks retain the flow until return. */
int steer_packet_flow_start(struct steer_packet_flow *);
/* Suspend only after pausing the packet engine. All queued bytes and borrowed
 * views expire. Resume after accepting the new settings, with the current MTU.
 * A late wake after stop may not restart a revoked session. Suspend returns
 * the token for this wake or zero if suspension is unavailable. */
uint64_t steer_packet_flow_suspend(struct steer_packet_flow *);
int steer_packet_flow_resume(struct steer_packet_flow *, uint64_t token, size_t mtu);
void steer_packet_flow_stop(struct steer_packet_flow *);
void steer_packet_flow_destroy(struct steer_packet_flow *);
/* Exactly one asynchronous read. The framework completion consumes its token.
 * The whole incoming batch is accepted or dropped. */
uint64_t steer_packet_read_begin(struct steer_packet_flow *);
int steer_packet_read_complete(struct steer_packet_flow *,uint64_t token,
                               const struct steer_mobile_packet *,size_t count);
/* Parallel arrays from NEPacketTunnelFlow. A mismatched batch consumes
 * the read token just like any other invalid framework completion. */
struct steer_packet_bytes { const uint8_t *data; size_t length; };
int steer_packet_read_vectors(struct steer_packet_flow *,uint64_t token,
    const struct steer_packet_bytes *,size_t packet_count,const int *families,size_t family_count);
/* Synchronous packet engine access. Pop copies into the caller's storage. */
int steer_packet_pop(struct steer_packet_flow *,uint8_t *,size_t capacity,
                     size_t *length,int *family);
int steer_packet_push(struct steer_packet_flow *,struct steer_mobile_packet);
/* Submit the borrowed view to writePackets on the same queue. Bytes are
 * valid until completion, suspend or stop. A failed write stops the session. */
uint64_t steer_packet_write_begin(struct steer_packet_flow *,
                                  struct steer_mobile_packet batch[STEER_MOBILE_BATCH],size_t *count);
int steer_packet_write_complete(struct steer_packet_flow *,uint64_t token,int written);
#endif
