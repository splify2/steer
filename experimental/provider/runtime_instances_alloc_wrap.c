/* SPDX-License-Identifier: GPL-3.0-only
 * ASan test-only linker wrappers. Count the linked host's heap, excluding
 * allocations made inside shared libraries (e.g. glibc's pthread stack cache).
 * ASan/LSan still inspect the entire process.
 */
#include <stdatomic.h>
#include <stddef.h>

/* GCC's ASan exports this even without allocator_interface.h. */
size_t __sanitizer_get_allocated_size(const volatile void *);
void *__real_malloc(size_t);
void *__real_calloc(size_t, size_t);
void *__real_realloc(void *, size_t);
char *__real_strdup(const char *);
void __real_free(void *);

static _Atomic size_t live_bytes;

size_t steer_lab_test_live_bytes(void)
{
    return atomic_load_explicit(&live_bytes, memory_order_relaxed);
}
static size_t allocated(const void *p)
{
    return p ? __sanitizer_get_allocated_size(p) : 0;
}
static void *charge(void *p)
{
    atomic_fetch_add_explicit(&live_bytes, allocated(p), memory_order_relaxed);
    return p;
}
void *__wrap_malloc(size_t n) { return charge(__real_malloc(n)); }
void *__wrap_calloc(size_t n, size_t size) { return charge(__real_calloc(n, size)); }
char *__wrap_strdup(const char *s) { return charge(__real_strdup(s)); }
void __wrap_free(void *p)
{
    atomic_fetch_sub_explicit(&live_bytes, allocated(p), memory_order_relaxed);
    __real_free(p);
}
void *__wrap_realloc(void *p, size_t n)
{
    size_t before = allocated(p);
    void *result = __real_realloc(p, n);
    if (result || !n)
        atomic_fetch_add_explicit(&live_bytes, allocated(result) - before, memory_order_relaxed);
    return result;
}
