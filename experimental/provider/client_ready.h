/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_PROTOTYPE_CLIENT_READY_H
#define STEER_PROTOTYPE_CLIENT_READY_H

#include "client_slots.h"

/* Shard-owner only. Zero initialization starts empty at cursor 0.
 * mark and clear are idempotent; index must be in [0, 1024). */
struct steer_client_ready {
    struct steer_client_slots bits;
    unsigned cursor;
};

static inline void steer_client_ready_mark(struct steer_client_ready *q, unsigned index)
{
    steer_client_slots_set_bit(&q->bits, index);
}

static inline void steer_client_ready_clear(struct steer_client_ready *q, unsigned index)
{
    unsigned w = index / 64;
    q->bits.words[w] &= ~steer_client_slot_bit(index);
    if (!q->bits.words[w]) q->bits.nonempty &= ~(1u << w);
}

static inline int steer_client_ready_pending(const struct steer_client_ready *q)
{
    return q->bits.nonempty != 0;
}

/* Consume in circular index order. out may be NULL when capacity is zero.
 * The owner can mark returned slots again for a subsequent batch. */
static inline unsigned steer_client_ready_batch(struct steer_client_ready *q,
                                                unsigned *out, unsigned capacity)
{
    unsigned n = 0;
    while (n < capacity && steer_client_ready_pending(q)) {
        unsigned w = q->cursor / 64;
        uint64_t bits = q->bits.words[w] & (UINT64_MAX << (q->cursor % 64));
        if (!bits) {
            /* Prefer words strictly after w, otherwise wrap to the first. */
            unsigned later = q->bits.nonempty & (~1u << w);
            w = steer_client_first_bit(later ? later : q->bits.nonempty);
            bits = q->bits.words[w];
        }
        unsigned index = 64 * w + steer_client_first_bit(bits);
        steer_client_ready_clear(q, index);
        q->cursor = (index + 1) % (64 * STEER_CLIENT_SLOT_WORDS);
        out[n++] = index;
    }
    return n;
}
#endif
