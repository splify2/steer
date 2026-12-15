/* Отказы стенда замера. В сам замер (build/bench.sh) эти обёртки не входят. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "scrypto.h"

static int scenario(const char *name) {
    const char *test = getenv("XS_BENCH_TEST");
    return test && !strcmp(test, name);
}

extern __typeof__(pthread_create) __real_pthread_create;
int __wrap_pthread_create(pthread_t *id, const pthread_attr_t *attr,
                          void *(*worker)(void *), void *arg) {
    if (scenario("create")) return EAGAIN;
    if (scenario("early")) {
        /* Рабочий получает управление до записи номера потока создателем. */
        worker(arg);
        _Exit(0);
    }
    return __real_pthread_create(id, attr, worker, arg);
}

int __wrap_pthread_setaffinity_np(pthread_t id, size_t size, const cpu_set_t *set) {
    (void)size; (void)set;
    if (!pthread_equal(id, pthread_self())) _Exit(3);
    return 0;
}

int __real_xs_rec_build(uint8_t *hdr, size_t body_n);
int __wrap_xs_rec_build(uint8_t *hdr, size_t body_n) {
    if (scenario("packet")) return -1;
    return __real_xs_rec_build(hdr, body_n);
}

extern __typeof__(pthread_join) __real_pthread_join;
int __wrap_pthread_join(pthread_t id, void **res) {
    int rc = __real_pthread_join(id, res);
    return scenario("join") ? ESRCH : rc;
}

extern __typeof__(sc_aead_seal) __real_sc_aead_seal;
int __wrap_sc_aead_seal(struct sc_aead *ctx, const uint8_t *nonce, const void *aad,
                        size_t n, uint8_t *buf, size_t length, uint8_t *tag) {
    if (scenario("cipher")) return -1;
    return __real_sc_aead_seal(ctx, nonce, aad, n, buf, length, tag);
}
