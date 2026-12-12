/* Стенд очереди: настоящий цикл и сокеты, управляемые отказы только в этом бинарнике. */
#include "dnsd_int.h"

int dnsd_main(int argc, char **argv, int (*retire)(pid_t));
int main(int argc, char **argv) {
    return dnsd_main(argc - 1, argv + 1, NULL);
}

/* У двух соседних вопросов origdst совпал случайный номер, у третьего — уже нет. */
ssize_t __wrap_getrandom(void *buf, size_t n, unsigned flags) {
    static unsigned i;
    (void)flags;
    memset(buf, i++ < 4 ? 1 : 2, n);
    return (ssize_t)n;
}

/* Один UDP-вопрос совсем не ушёл на петлю. */
ssize_t __real_send(int, const void *, size_t, int);
ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    if (n >= 17 && !memcmp((const uint8_t *)buf + 12, "\004fail", 5)) {
        errno = ENOBUFS;
        return -1;
    }
    return __real_send(fd, buf, n, flags);
}

/* Группа failover ещё ищет ответ, когда вышел срок ожидания клиента. */
int __real_dup_ask(size_t, const uint8_t *, size_t, dup_done_fn, void *);
int __wrap_dup_ask(size_t idx, const uint8_t *q, size_t n, dup_done_fn cb, void *ctx) {
    if (n >= 17 && !memcmp(q + 12, "\004slow", 5)) {
        g_pending[(uintptr_t)ctx & PENDING_IDX_MASK].expire = 0;
        return 0;
    }
    return __real_dup_ask(idx, q, n, cb, ctx);
}
