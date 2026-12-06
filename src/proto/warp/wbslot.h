/* One bounded, private write-ahead record for all canonical files of a managed slot.
 * STAGED/SWITCHING selects the entire OLD image; COMMITTED selects the entire NEW one.
 * Recovery does not register or contact any provider. */
#ifndef STEER_WBSLOT_H
#define STEER_WBSLOT_H
#include <stddef.h>
struct wb_reg;
#include <stdint.h>
enum wb_part { WB_REGFILE, WB_CONF, WB_POINT, WB_PIN, WB_PARTS };
enum wb_phase { WB_STAGED = 1, WB_SWITCHING, WB_COMMITTED };
#define WB_IMAGE_MAX 24576
struct wb_image {
    uint32_t size[WB_PARTS];
    char bytes[WB_IMAGE_MAX];
};
struct wb_record {
    uint32_t version, phase;
    char id[33], rev[33];
    struct wb_image old, next;
};
struct wb_slot {
    int dir;
    char stem[48];
    struct wb_record r;
};
/* Load active files into old+next. Refuse to start over unresolved intent. */
int wb_slot_start(struct wb_slot *s, int dir, const char *stem, const char *id, const char *rev);
/* Start a replacement of a replayed but silent image. The old intent stays
 * authoritative until stage atomically replaces it; both select the same base. */
int wb_slot_rebase(struct wb_slot *s, int dir, const char *stem, const char *id, const char *rev);
int wb_slot_put(struct wb_image *i, int part, const void *data, size_t n);
const void *wb_slot_get(const struct wb_image *i, int part, size_t *n);
int wb_slot_stage(struct wb_slot *s);
int wb_slot_decide(struct wb_slot *s, enum wb_phase phase);
int wb_slot_read(struct wb_slot *s, int dir, const char *stem); /* 0 found, 1 absent, -1 corrupt */
int wb_slot_publish(struct wb_slot *s);                         /* idempotent, ordered by durable decision */
int wb_slot_retire(struct wb_slot *s);                          /* only after local replay + verified transport */
/* Typed private files. Address and port are read back, never taken from ctl. */
struct wb_endpoint {
    char ip[48];
    unsigned port;
    long long since;
};
int wb_point_get(int dir, const char *stem, int pin, struct wb_endpoint *);
int wb_point_set(int dir, const char *stem, int pin, const struct wb_endpoint *);
int wb_point_image(struct wb_image *, int pin, const struct wb_endpoint *);
int wb_slot_import_rotation(struct wb_slot *);
struct wb_shape;
int wb_image_peer(struct wb_image *, const struct wb_endpoint *, const struct wb_reg *, const struct wb_shape *);
#endif
