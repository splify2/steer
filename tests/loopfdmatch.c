/* Black-box FD registration tests. Only the wait is observed: events, masks,
 * batch contents and registration lifetimes all come from real Linux epoll. */
#define _GNU_SOURCE
#include "loop.h"
#include "unit.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

static struct loop *draining;
static int batch, batch_size, batch_limit;
static int deny_index, denied;

void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size) {
    /* Reject the optional bucket array, not the individual registrations. */
    if (deny_index && n > 1 && size == sizeof(void *)) {
        denied++;
        errno = ENOMEM;
        return NULL;
    }
    return __real_calloc(n, size);
}

int __real_epoll_wait(int, struct epoll_event *, int, int);
int __wrap_epoll_wait(int ep, struct epoll_event *ev, int count, int timeout) {
    (void)timeout;
    /* All producers run synchronously, before the wait. An empty poll is the
     * end of the case, even if a broken registration missed its callback. */
    int n = __real_epoll_wait(ep, ev, count, 0);
    if (n == 0) loop_stop(draining, 0);
    if (n > 0) {
        batch_size = n;
        /* Even with one event per batch, no case can produce more than this.
         * Fail instead of spinning if a deleted, readable FD stays in epoll. */
        assert(++batch <= batch_limit);
    }
    return n;
}

static void drain(struct loop *l, int max_batches) {
    draining = l;
    batch = 0;
    batch_limit = max_batches;
    assert(loop_run(l) == 0);
    draining = NULL;
}

struct probe {
    int fd;
    uint64_t value;
    int calls;
};

static struct probe probe_new(unsigned value) {
    int fd = eventfd(value, EFD_NONBLOCK | EFD_CLOEXEC);
    assert(fd >= 0);
    return (struct probe){.fd = fd, .value = value};
}

static void readable(struct loop *l, int fd, uint32_t events, void *arg) {
    (void)l;
    struct probe *p = arg;
    uint64_t value;
    assert(p && fd == p->fd && events == EPOLLIN);
    assert(eventfd_read(fd, &value) == 0 && value == p->value);
    assert(++p->calls == 1);
}

static void forbidden(struct loop *l, int fd, uint32_t events, void *arg) {
    (void)l; (void)fd; (void)events; (void)arg;
    assert(0 && "callback from failed ADD");
}

static void missing(struct loop *l, int fd) {
    errno = 0;
    assert(loop_fd_mod(l, fd, EPOLLIN) == -1 && errno == ENOENT);
    loop_fd_del(l, fd);  /* void; must be harmless even when repeated */
    loop_fd_del(l, fd);
}

static void duplicate_and_missing(struct loop *l) {
    struct probe p = probe_new(11), absent = probe_new(12);
    assert(loop_fd_add(l, p.fd, EPOLLIN, readable, &p) == 0);
    missing(l, absent.fd);  /* valid, readable, never registered */
    uint64_t value;
    check("missing MOD reports ENOENT; repeated DEL leaves FD untouched", 1,
          eventfd_read(absent.fd, &value) == 0 && value == absent.value);
    errno = 0;
    assert(loop_fd_add(l, p.fd, EPOLLOUT, forbidden, NULL) == -1 && errno == EEXIST);
    drain(l, 1);            /* no intervening MOD to repair a clobbered mask */
    check("failed duplicate ADD preserves callback, argument and mask", 1, p.calls);
    assert(loop_fd_mod(l, p.fd, EPOLLIN) == 0); /* lookup still finds original */
    loop_fd_del(l, p.fd);
    missing(l, p.fd);
    close(absent.fd);
    close(p.fd);
}

static void sparse(struct loop *l) {
    struct rlimit lim;
    assert(getrlimit(RLIMIT_NOFILE, &lim) == 0);
    if (lim.rlim_cur < 1024) {
        puts("SKIP sparse high FDs: RLIMIT_NOFILE < 1024");
        return;
    }
    int top = lim.rlim_cur < 131072 ? (int)lim.rlim_cur : 131072;
    struct probe p[] = {probe_new(1), probe_new(2), probe_new(3)};
    int stride = 1;
    while (4 * stride < top - p[0].fd) stride *= 2;
    for (int i = 1; i < 3; i++) {
        /* Aim for identical low bits, without overwriting an inherited FD. */
        int high = fcntl(p[i].fd, F_DUPFD_CLOEXEC, p[0].fd + i * stride);
        assert(high >= 0);
        close(p[i].fd);
        p[i].fd = high;
    }
    printf("sparse FDs: %d, %d, %d\n", p[0].fd, p[1].fd, p[2].fd);
    for (int i = 0; i < 3; i++)
        assert(loop_fd_add(l, p[i].fd, 0, readable, &p[i]) == 0);
    for (int i = 2; i >= 0; i--)
        assert(loop_fd_mod(l, p[i].fd, EPOLLIN) == 0);
    loop_fd_del(l, p[1].fd);
    missing(l, p[1].fd);  /* keep it open and readable until after dispatch */
    drain(l, 2);
    check("sparse MOD/DEL preserves both live neighbors", 1,
          p[0].calls == 1 && p[1].calls == 0 && p[2].calls == 1);
    for (int i = 0; i < 3; i++) {
        loop_fd_del(l, p[i].fd);
        close(p[i].fd);
    }
}

static void bulk(struct loop *l, int oom) {
    enum { N = 192 };
    struct probe p[N];
    deny_index = oom;
    for (int i = 0; i < N; i++) {
        p[i] = probe_new(i + 1);
        assert(loop_fd_add(l, p[i].fd, 0, readable, &p[i]) == 0);
    }
    deny_index = 0;
    if (oom) assert(denied > 0);
    for (int j = 0; j < N; j++) {
        int i = (37 * j) % N;  /* visits every FD, not in allocation order */
        assert(loop_fd_mod(l, p[i].fd, EPOLLIN) == 0);
        if (i % 3 == 0) {
            loop_fd_del(l, p[i].fd);
            missing(l, p[i].fd);
        } else if (i % 3 == 1) {
            assert(loop_fd_mod(l, p[i].fd, 0) == 0);
        }
    }
    drain(l, N / 3);
    int wrong = 0;
    for (int i = 0; i < N; i++) {
        wrong += p[i].calls != (i % 3 == 2);
        loop_fd_del(l, p[i].fd);
        close(p[i].fd);
    }
    check(oom ? "bucket OOM: registrations survive on the list" :
          "bulk: exactly the enabled registrations receive their own data", 0, wrong);
}

static void populate_index(struct loop *l) {
    int fds[17];
    for (int i = 0; i < 17; i++) {
        fds[i] = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        assert(fds[i] >= 0);
        assert(loop_fd_add(l, fds[i], 0, forbidden, NULL) == 0);
    }
    for (int i = 0; i < 17; i++) {
        loop_fd_del(l, fds[i]);
        close(fds[i]);
    }
}
struct reuse {
    int pair[2][2], fresh[2], replace_file;
    int old_calls, new_calls, victim;
};

static void recv_byte(int fd, char want) {
    char got;
    assert(read(fd, &got, 1) == 1 && got == want);
}

static void replacement(struct loop *l, int fd, uint32_t events, void *arg) {
    struct reuse *s = arg;
    assert(batch > 1 && fd == s->victim && events == EPOLLIN);
    recv_byte(fd, 'N');
    assert(++s->new_calls == 1);
    assert(loop_fd_mod(l, fd, EPOLLIN) == 0); /* survived end-of-batch reap */
}

static void original(struct loop *l, int fd, uint32_t events, void *arg) {
    struct reuse *s = arg;
    /* Whichever callback wins retires the other event already returned by
     * this same wait. Neither kernel ready-list order nor FD order matters. */
    assert(batch == 1 && batch_size == 2 && ++s->old_calls == 1);
    int i = fd == s->pair[0][0] ? 0 : 1;
    assert(fd == s->pair[i][0] && events == EPOLLIN);
    recv_byte(fd, '0' + i);
    int victim = s->victim = s->pair[1-i][0];
    int peer = s->pair[1-i][1];
    loop_fd_del(l, victim);
    missing(l, victim);
    recv_byte(victim, '0' + (1-i));
    if (s->replace_file) {
        assert(dup2(s->fresh[0], victim) == victim); /* same number, new socket */
        peer = s->fresh[1];
    }
    assert(loop_fd_add(l, victim, 0, replacement, s) == 0);
    assert(loop_fd_mod(l, victim, EPOLLIN) == 0);
    assert(write(peer, "N", 1) == 1);
}

static void queued(struct loop *l, int replace_file) {
    struct reuse s = {.replace_file = replace_file};
    int type = SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC;
    if (replace_file) assert(socketpair(AF_UNIX, type, 0, s.fresh) == 0);
    for (int i = 0; i < 2; i++) {
        assert(socketpair(AF_UNIX, type, 0, s.pair[i]) == 0);
        assert(loop_fd_add(l, s.pair[i][0], EPOLLIN, original, &s) == 0);
        char byte = '0' + i;
        assert(write(s.pair[i][1], &byte, 1) == 1);
    }
    drain(l, 2);
    check(replace_file ? "queued event cannot reach reused socket FD" :
                         "queued event cannot reach re-ADD of same socket", 1,
          s.old_calls == 1 && s.new_calls == 1);
    for (int i = 0; i < 2; i++) {
        loop_fd_del(l, s.pair[i][0]);
        close(s.pair[i][0]);
        close(s.pair[i][1]);
    }
    if (replace_file) { close(s.fresh[0]); close(s.fresh[1]); }
}

int main(void) {
    struct loop *l = loop_new(); assert(l);
    duplicate_and_missing(l); loop_free(l);
    l = loop_new(); assert(l);
    populate_index(l); sparse(l); loop_free(l);
    for (int oom = 0; oom <= 1; oom++) {
        l = loop_new(); assert(l);
        bulk(l, oom); loop_free(l);
    }
    for (int indexed = 0; indexed <= 1; indexed++) {
        for (int replace = 0; replace <= 1; replace++) {
            l = loop_new(); assert(l);
            if (indexed) populate_index(l);
            queued(l, replace); loop_free(l);
        }
    }
    return unit_done("loopfdmatch");
}
