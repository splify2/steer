/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_PROTOTYPE_CLIENT_SLOTS_H
#define STEER_PROTOTYPE_CLIENT_SLOTS_H

#include <stdint.h>

/* Shard-owned index of reusable TCP client slots. The low bit in the first
 * nonempty word preserves the original lowest-free-slot admission order, but
 * accepting a connection no longer walks through the (large) client structs. */
#define STEER_CLIENT_SLOT_WORDS 16u
struct steer_client_slots {
    uint64_t words[STEER_CLIENT_SLOT_WORDS];
    unsigned nonempty;
};

/* Shared bitmap primitives: index < 64 * STEER_CLIENT_SLOT_WORDS;
 * first_bit requires a nonzero mask. */
static inline uint64_t steer_client_slot_bit(unsigned index)
{
    return UINT64_C(1) << (index % 64);
}

static inline unsigned steer_client_first_bit(uint64_t bits)
{
    return (unsigned)__builtin_ctzll(bits);
}

static inline void steer_client_slots_set_bit(struct steer_client_slots *s, unsigned index)
{
    unsigned w = index / 64;
    s->words[w] |= steer_client_slot_bit(index);
    s->nonempty |= 1u << w;
}

static inline int steer_client_slots_init(struct steer_client_slots *s, unsigned limit)
{
    if (!limit || limit > 64u * STEER_CLIENT_SLOT_WORDS) return 0;
    s->nonempty = 0;
    for (unsigned w = 0; w < STEER_CLIENT_SLOT_WORDS; ++w) {
        unsigned n = limit < 64 ? limit : 64;
        s->words[w] = n == 64 ? UINT64_MAX : (UINT64_C(1) << n) - 1;
        if (n) s->nonempty |= 1u << w;
        limit -= n;
    }
    return 1;
}

static inline int steer_client_slot_take(struct steer_client_slots *s)
{
    if (!s->nonempty) return -1;
    unsigned w = steer_client_first_bit(s->nonempty);
    uint64_t bits = s->words[w];
    unsigned bit = steer_client_first_bit(bits);
    s->words[w] = bits & (bits - 1);
    if (!s->words[w]) s->nonempty &= ~(1u << w);
    return (int)(64 * w + bit);
}

/* Only for an index obtained from take, after its last callback and release. */
static inline void steer_client_slot_return(struct steer_client_slots *s, unsigned index)
{
    steer_client_slots_set_bit(s, index);
}
#endif
