#ifndef STEER_XSPROVIDER_H
#define STEER_XSPROVIDER_H
#include "xshake.h"
#include "xsstream.h"

#define XS_CHANNEL_HDR 8
#define XS_PATH 3
#define XS_MESH 4
#define XS_TEST_PATH 5
static inline int xs_path_allowed(const struct xs_trust *t) {
    const uint8_t *b = xs_leaf(t,NULL);
    return b && (b[7] & XS_LINK);
}
struct xs_channel {
    uint32_t receive_kbps;
    int receive,classes;
    uint16_t mask;
    uint8_t mode;
    uint8_t switches; /* XSW1, только в запросе 7 режима 3 */
    uint64_t until;
    struct xs_cert peer;
};
/* Клиент вызывает сразу после xs_hs_client_finish, до отправки Finished.
 * Сервер уже проверил Finished в xs_hs_server_confirm. */
int xs_upgrade(struct xs_stream *st, struct xs_hs *hs, const struct xs_trust *t,
               struct xs_channel *ch, struct tls13_keys *tx, struct tls13_keys *rx);
void xs_frame_put(uint8_t *p, uint8_t service, uint8_t op, uint32_t id);
int xs_frame_read(const uint8_t *p, size_t n, uint8_t service, uint8_t op, uint32_t id);
int xs_stream_wait(struct xs_stream *st, size_t n, const uint8_t **out);
#endif
