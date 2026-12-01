/* SPDX-License-Identifier: GPL-3.0-only */
#include "client_ready.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void check_edges(void)
{
    struct steer_client_ready q = {0};
    unsigned out[8];
    assert(!steer_client_ready_pending(&q));
    assert(steer_client_ready_batch(&q, out, 8) == 0);
    steer_client_ready_mark(&q, 64);
    steer_client_ready_mark(&q, 64);
    steer_client_ready_clear(&q, 65);
    assert(steer_client_ready_batch(&q, NULL, 0) == 0);
    assert(steer_client_ready_pending(&q));
    assert(steer_client_ready_batch(&q, out, 8) == 1 && out[0] == 64);
    assert(!steer_client_ready_pending(&q));

    const unsigned indices[] = {1023, 1022, 128, 127, 65, 64, 63, 0};
    for (unsigned i = 0; i < sizeof(indices) / sizeof(indices[0]); ++i)
        steer_client_ready_mark(&q, indices[i]);
    steer_client_ready_clear(&q, 65);
    steer_client_ready_clear(&q, 65);
    assert(steer_client_ready_batch(&q, out, 3) == 3);
    assert(out[0] == 127 && out[1] == 128 && out[2] == 1022);
    assert(steer_client_ready_batch(&q, out, 8) == 4);
    assert(out[0] == 1023 && out[1] == 0 && out[2] == 63 && out[3] == 64);
    assert(!steer_client_ready_pending(&q));
}

static void check_fairness(void)
{
    struct steer_client_ready q = {0};
    unsigned out[32];
    for (unsigned i = 0; i < 32; ++i) steer_client_ready_mark(&q, i);
    steer_client_ready_mark(&q, 1023);
    assert(steer_client_ready_batch(&q, out, 32) == 32);
    for (unsigned i = 0; i < 32; ++i) {
        assert(out[i] == i);
        steer_client_ready_mark(&q, out[i]);
    }
    assert(steer_client_ready_batch(&q, out, 32) == 32 && out[0] == 1023);
    for (unsigned i = 1; i < 32; ++i) assert(out[i] == i - 1);
    assert(steer_client_ready_batch(&q, out, 32) == 1 && out[0] == 31);
    assert(!steer_client_ready_pending(&q));
}

enum { SLOTS = 1024 };

/* The reference scans at most one lap, independent of bitmap word boundaries. */
static void compare_batch(struct steer_client_ready *q, unsigned char *model,
                          unsigned *cursor, unsigned capacity)
{
    unsigned out[SLOTS], start = *cursor, n = 0;
    unsigned got = steer_client_ready_batch(q, out, capacity);
    for (unsigned d = 0; d < SLOTS && n < capacity; ++d) {
        unsigned i = (start + d) % SLOTS;
        if (!model[i]) continue;
        assert(n < got && out[n] == i);
        ++n;
        model[i] = 0;
        *cursor = (i + 1) % SLOTS;
    }
    assert(n == got);
}

static void check_model(void)
{
    struct steer_client_ready q = {0};
    unsigned char model[SLOTS] = {0};
    unsigned cursor = 0;
    uint32_t r = 1;
    for (unsigned step = 0; step < 4096; ++step) {
        r ^= r << 13;
        r ^= r >> 17;
        r ^= r << 5;
        unsigned i = (r >> 8) % SLOTS;
        if (r & 8) i %= 64; /* Revisit some slots often. */
        unsigned op = r % 8;
        if (op < 5) {
            steer_client_ready_mark(&q, i);
            model[i] = 1;
        } else if (op < 7) {
            steer_client_ready_clear(&q, i);
            model[i] = 0;
        } else {
            compare_batch(&q, model, &cursor, (r >> 24) % 9);
        }
        assert(steer_client_ready_pending(&q) == (memchr(model, 1, SLOTS) != NULL));
    }
    compare_batch(&q, model, &cursor, SLOTS);
    assert(!steer_client_ready_pending(&q));
}

int main(void)
{
    check_edges();
    check_fairness();
    check_model();
    puts("TCP client ready: boundaries, batch fairness and model passed");
    return 0;
}
