/* SPDX-License-Identifier: GPL-3.0-only */
#include "client_slots.h"
#include <assert.h>
#include <stdio.h>

static void check(unsigned n)
{
    struct steer_client_slots s;
    assert(steer_client_slots_init(&s, n));
    for (unsigned i = 0; i < n; ++i) assert(steer_client_slot_take(&s) == (int)i);
    assert(steer_client_slot_take(&s) == -1);
    /* Fragment a full pool in reverse order. Holding unrelated slots must
     * never hide these holes or make any other index reusable. */
    for (unsigned i = n; i-- > 0;)
        if (i % 3 == 0 || i + 1 == n) steer_client_slot_return(&s, i);
    for (unsigned i = 0; i < n; ++i)
        if (i % 3 == 0 || i + 1 == n) assert(steer_client_slot_take(&s) == (int)i);
    assert(steer_client_slot_take(&s) == -1);
    for (unsigned i = n; i-- > 0;) steer_client_slot_return(&s, i);
    for (unsigned i = 0; i < n; ++i) assert(steer_client_slot_take(&s) == (int)i);
    assert(steer_client_slot_take(&s) == -1);
}

int main(void)
{
    struct steer_client_slots s;
    assert(!steer_client_slots_init(&s, 0));
    assert(!steer_client_slots_init(&s, 64 * STEER_CLIENT_SLOT_WORDS + 1));
    for (unsigned n = 1; n <= 64 * STEER_CLIENT_SLOT_WORDS; ++n) check(n);
    puts("TCP slot admission: capacity, lowest index and fragmented reuse passed");
    return 0;
}
