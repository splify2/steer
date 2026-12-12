#ifndef STEER_XSPROVIDER_H
#define STEER_XSPROVIDER_H
#include "xshake.h"
#include "xsstream.h"

#define XS_CHANNEL_HDR 8
struct xs_channel {
    uint16_t mask;
    uint8_t mode;
    uint64_t until;
    struct xs_cert peer;
};
int xs_upgrade(struct xs_stream *st, struct xs_hs *hs, const struct xs_trust *t,
               struct xs_channel *ch, struct tls13_keys *tx, struct tls13_keys *rx);
void xs_frame_put(uint8_t *p, uint8_t service, uint8_t op, uint32_t id);
int xs_frame_read(const uint8_t *p, size_t n, uint8_t service, uint8_t op, uint32_t id);
int xs_stream_wait(struct xs_stream *st, size_t n, const uint8_t **out);
#endif
