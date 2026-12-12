/* Стенд очереди: настоящий цикл и сокеты, управляемые отказы только в этом бинарнике. */
#include "dnsd_int.h"
#include "dupint.h"
#include <sys/resource.h>

static int pools[32], pool_n, udp_n, pending_idle, slow_fd = -1;
static const char *slow_path;
static time_t shift;

static int bootstrap_port;

int dnsd_main(int argc, char **argv, int (*retire)(pid_t));
static int check_rcvbuf(void);
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--buffer")) return check_rcvbuf();
    if (argc == 3 && !strcmp(argv[1], "--bootstrap")) {
        bootstrap_port = atoi(argv[2]);
        const char servers[][46] = { "127.0.0.1" };
        struct sockaddr_storage addr;
        long ttl;
        int n = dup_bootstrap("boot.test", servers, 1, 0, 400, &addr, 1, &ttl);
        return n > 0 ? 1 : 0;
    }
    slow_path = getenv("DNS_TEST_STALL");
    if (slow_path) {
        struct rlimit rl = { 128, 128 };
        if (setrlimit(RLIMIT_NOFILE, &rl)) return 3;
    }
    int rc = dnsd_main(argc - 1, argv + 1, NULL);
    if (getenv("DNS_TEST_POOL")) {
        if (!pool_n) return 4;
        for (int i = 0; i < pool_n; i++)
            if (fcntl(pools[i], F_GETFD) >= 0) return 5;
    }
    return rc;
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
    if (getenv("DNS_TEST_DLOG") && n > 2 && *(const char *)buf == '{') {
        shift++;
        return __real_send(fd, buf, 1, flags);
    }
    if (slow_path && fd == slow_fd && access(slow_path, F_OK) != 0) {
        usleep(10000);
        errno = EAGAIN;
        return -1;
    }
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
    if (n >= 17 && !memcmp(q + 12, "\004down", 5)) return -1;
    return __real_dup_ask(idx, q, n, cb, ctx);
}

/* Перематываем только длинное ожидание следующего отчёта, без изменения часов ОС. */
int __real_clock_gettime(clockid_t, struct timespec *);
int __wrap_clock_gettime(clockid_t clock, struct timespec *t) {
    int rc = __real_clock_gettime(clock, t);
    if (!rc && clock == CLOCK_MONOTONIC) t->tv_sec += shift;
    return rc;
}
int __real_epoll_wait(int, struct epoll_event *, int, int);
int __wrap_epoll_wait(int fd, struct epoll_event *events, int count, int timeout) {
    /* Сигнал уже доставлен, а ядро ещё не начало ждать события. */
    static int signalled;
    if (!signalled && timeout < 0 && getenv("DNS_TEST_SIGNAL")) {
        signalled = 1;
        raise(atoi(getenv("DNS_TEST_SIGNAL")));
    }
    if (pending_idle) {
        pending_idle = 0;
        shift += 12;
        return 0;
    }
    if (timeout > 50000 && timeout <= 60000) {
        shift += (timeout + 999) / 1000;
        return 0;
    }
    return __real_epoll_wait(fd, events, count, timeout);
}

/* Сама связь остаётся на петле. У принятого TCP-клиента меняем только
 * адрес для учёта доли, от которой пересыльщик на петле освобождён. */
int __real_accept(int, struct sockaddr *, socklen_t *);
int __wrap_accept(int fd, struct sockaddr *peer, socklen_t *len) {
    int c = __real_accept(fd, peer, len);
    if (c >= 0 && peer && (peer->sa_family == AF_INET6 || peer->sa_family == AF_INET)) {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(0xc0000201) };
        memcpy(peer, &a, sizeof(a));
        *len = sizeof(a);
    }
    return c;
}

/* Размеры ядра для трёх вариантов сокета, без изменения системных настроек. */
static int rcvbuf, force, fallback;
#define STUB_FD 0x1fffffff
int __real_getsockopt(int, int, int, void *, socklen_t *);
int __wrap_getsockopt(int fd, int level, int name, void *val, socklen_t *len) {
    if (fd == STUB_FD && name == SO_RCVBUF) {
        memcpy(val, &rcvbuf, sizeof(rcvbuf));
        *len = sizeof(rcvbuf);
        return 0;
    }
    return __real_getsockopt(fd, level, name, val, len);
}
int __real_setsockopt(int, int, int, const void *, socklen_t);
int __wrap_setsockopt(int fd, int level, int name, const void *val, socklen_t len) {
    if (fd == STUB_FD) {
        if (name == SO_RCVBUFFORCE && !force) { errno = EPERM; return -1; }
        if (name == SO_RCVBUF) fallback++;
        rcvbuf = 2 * *(const int *)val;
        return 0;
    }
    return __real_setsockopt(fd, level, name, val, len);
}
static int check_rcvbuf(void) {
    rcvbuf = 212992;
    dnsd_rcvbuf(STUB_FD);
    if (fallback != 1 || rcvbuf != 2 * DNSD_RCVBUF) return 1;
    force = 1;
    rcvbuf = 65536;
    dnsd_rcvbuf(STUB_FD);
    if (fallback != 1 || rcvbuf != 2 * DNSD_RCVBUF) return 2;
    rcvbuf = 4 * DNSD_RCVBUF;
    dnsd_rcvbuf(STUB_FD);
    return rcvbuf == 4 * DNSD_RCVBUF ? 0 : 3;
}

/* Стенд bootstrap слушает на свободном порту петли. */
int __real_connect(int, const struct sockaddr *, socklen_t);
int __wrap_connect(int fd, const struct sockaddr *peer, socklen_t len) {
    if (bootstrap_port && peer->sa_family == AF_INET) {
        struct sockaddr_in local = *(const struct sockaddr_in *)peer;
        local.sin_port = htons(bootstrap_port);
        return __real_connect(fd, (const struct sockaddr *)&local, sizeof(local));
    }
    return __real_connect(fd, peer, len);
}

/* У первого TCP-клиента запись временно занята либо прошёл срок простоя. */
ssize_t __real_sendmsg(int, const struct msghdr *, int);
ssize_t __wrap_sendmsg(int fd, const struct msghdr *msg, int flags) {
    if (msg->msg_iovlen == 2 && msg->msg_iov[0].iov_len == 2) {
        if (getenv("DNS_TEST_IDLE")) pending_idle = 1;
        if (slow_path && slow_fd < 0) {
            slow_fd = fd;
            fputs("запись занята\n", stderr);
            errno = EAGAIN;
            return -1;
        }
    }
    return __real_sendmsg(fd, msg, flags);
}

/* В режиме origdst первые два UDP-сокета — слушающий и основной.
 * Остальные должны закрыться вместе с пулом, даже при отказе epoll. */
int __real_epoll_ctl(int, int, int, struct epoll_event *);
int __wrap_epoll_ctl(int ep, int op, int fd, struct epoll_event *ev) {
    if (op == EPOLL_CTL_ADD && getenv("DNS_TEST_ADD")) {
        int kind;
        socklen_t len = sizeof(kind);
        if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &len) && kind == SOCK_DGRAM &&
            ++udp_n == atoi(getenv("DNS_TEST_ADD"))) {
            errno = ENOMEM;
            return -1;
        }
    }
    if (op == EPOLL_CTL_ADD && getenv("DNS_TEST_POOL")) {
        int kind, family;
        socklen_t len = sizeof(kind);
        if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &len) && kind == SOCK_DGRAM &&
            !getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &family, &len) &&
            (family == AF_INET || family == AF_INET6) && ++udp_n > 2 && pool_n < 32) {
            pools[pool_n++] = fd;
            if (getenv("DNS_TEST_EPOLL")) {
                errno = ENOMEM;
                return -1;
            }
        }
    }
    return __real_epoll_ctl(ep, op, fd, ev);
}
