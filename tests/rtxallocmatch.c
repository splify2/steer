/* Счётчики относятся только к коду, с которым скомпонован тест; libc не оборачивается. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>
#include "rtx.h"

static size_t allocs, frees, maps, unmaps, mapped;
static int fail_map;
void *__real_malloc(size_t);
void __real_free(void *);
void *__real_mmap(void *, size_t, int, int, int, off_t);
int __real_munmap(void *, size_t);

void *__wrap_malloc(size_t n) {
    void *p = __real_malloc(n);
    if (p) allocs++;
    return p;
}

void __wrap_free(void *p) {
    if (p) frees++;
    __real_free(p);
}

void *__wrap_mmap(void *p, size_t n, int prot, int flags, int fd, off_t off) {
    if (fail_map) { errno = ENOMEM; return MAP_FAILED; }
    void *q = __real_mmap(p, n, prot, flags, fd, off);
    if (q != MAP_FAILED) { maps++; mapped += n; }
    return q;
}

int __wrap_munmap(void *p, size_t n) {
    int rc = __real_munmap(p, n);
    if (rc == 0) { unmaps++; mapped -= n; }
    return rc;
}

int main(void) {
    enum { N = 1000, CYCLES = 10, SMALL = 32 * 1024, LARGE = 256 * 1024 };
    static struct rtx rs[N];
    static unsigned char payload[LARGE];
    payload[0] = 17;
    for (int pass = 0; pass < CYCLES; pass++) {
        for (int i = 0; i < N; i++) {
            if (rtx_init(&rs[i], SMALL) != 0) return 1;
            rtx_push(&rs[i], payload, SMALL);
            if (rtx_grow(&rs[i], LARGE) != 0) return 1;
            rtx_push(&rs[i], payload, LARGE - SMALL);
        }
        if (mapped != (size_t)N * LARGE) return 1;
        for (int i = 0; i < N; i++) rtx_done(&rs[i]);
        if (mapped || maps != unmaps || allocs || frees) return 1;
    }
    if (rtx_init(&rs[0], SMALL) != 0) return 1;
    rtx_push(&rs[0], payload, 1);
    fail_map = 1;
    const unsigned char *p;
    if (rtx_grow(&rs[0], LARGE) != -1 || rs[0].cap != SMALL ||
        rtx_peek(&rs[0], 1, &p) != 1 || *p != payload[0]) return 1;
    if (rtx_init(&rs[1], SMALL) != -1 || rs[1].buf || rs[1].cap) return 1;
    rtx_done(&rs[0]);
    rtx_done(&rs[1]);
    if (mapped || maps != unmaps || maps != 2u * N * CYCLES + 1 || allocs || frees) return 1;
    printf("PASS: %d×%d колец, mmap/munmap %zu/%zu, malloc/free %zu/%zu, остаток %zu байт\n",
           CYCLES, N, maps, unmaps, allocs, frees, mapped);
    return 0;
}
