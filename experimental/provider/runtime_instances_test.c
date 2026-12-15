/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "loop.h"
#include "loopback_host.h"
#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifdef STEER_RUNTIME_ASAN
#include <sanitizer/lsan_interface.h>
size_t steer_lab_test_live_bytes(void);
#endif

enum { CYCLES = 50, IO_MS = 3000, STOP_MS = 2000, PAYLOAD = 32797 };
enum { READY = 1, STOP, RESUME, QUIET };
struct runner {
    pthread_t thread;
    int channel[2];
    char config[512];
};
struct owner {
    struct steer_lab_runtime *runtime;
    struct loop_timer *quiet;
    int channel;
};
struct flow { int client, upstream; };
struct resources { unsigned fds, threads; size_t bytes; };

static void wait_fd(int fd, short events, int64_t deadline)
{
    struct pollfd p = {fd, events, 0};
    int result;
    do {
        int64_t ms = deadline - loop_now_ms();
        assert(ms > 0 && ms <= IO_MS);
        result = poll(&p, 1, (int)ms);
    } while (result < 0 && errno == EINTR);
    assert(result == 1 && (p.revents & (events | POLLHUP | POLLERR)));
}
static void transfer(int fd, void *data, size_t size, int sending, int64_t deadline)
{
    uint8_t *p = data;
    while (size) {
        wait_fd(fd, sending ? POLLOUT : POLLIN, deadline);
        ssize_t n = sending ? send(fd, p, size, MSG_NOSIGNAL) : recv(fd, p, size, 0);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        assert(n > 0);
        p += n; size -= (size_t)n;
    }
}
static void send_byte(int fd, uint8_t value, int64_t deadline)
{
    transfer(fd, &value, 1, 1, deadline);
}
static uint8_t receive_byte(int fd, int64_t deadline)
{
    uint8_t value;
    transfer(fd, &value, 1, 0, deadline);
    return value;
}
static void quiet_ready(struct loop *loop, struct loop_timer *timer, void *user)
{
    struct owner *owner = user;
    (void)loop;
    if (steer_lab_runtime_pending_reads(owner->runtime) != 2) {
        loop_timer_set(timer, 1);
        return;
    }
    send_byte(owner->channel, QUIET, loop_now_ms() + IO_MS);
}
static void command_ready(struct loop *loop, int fd, uint32_t events, void *user)
{
    struct owner *owner = user;
    int64_t deadline = loop_now_ms() + STOP_MS;
    (void)events;
    uint8_t command = receive_byte(fd, deadline);
    if (command == QUIET) {
        loop_timer_set(owner->quiet, 0);
        return;
    }
    assert(command == STOP);
    unsigned pending = steer_lab_runtime_stop(owner->runtime);
    assert(pending == 2); /* one incomplete read in each relay direction */
    send_byte(fd, (uint8_t)pending, deadline);
    /* A has requested cancellation and cannot dispatch completions until
     * this callback returns. The test drives B through this exact interval. */
    assert(receive_byte(fd, deadline) == RESUME);
    loop_fd_del(loop, fd);
}
static void *run(void *arg)
{
    const struct runner *r = arg;
    struct loop *loop = loop_new();
    assert(loop);
    struct owner owner = {.runtime = steer_lab_runtime_create(loop, r->config, strlen(r->config)),
        .channel = r->channel[1]};
    assert(owner.runtime);
    owner.quiet = loop_timer_new(loop, quiet_ready, &owner);
    assert(owner.quiet);
    assert(!loop_fd_add(loop, r->channel[1], EPOLLIN, command_ready, &owner));
    send_byte(r->channel[1], READY, loop_now_ms() + IO_MS);
    assert(!loop_run(loop));
    loop_timer_free(owner.quiet);
    steer_lab_runtime_destroy(owner.runtime);
    loop_free(loop);
    return NULL;
}
static struct sockaddr_in local(uint16_t port)
{
    return (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
}
static int listen_local(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    struct sockaddr_in address = local(0);
    socklen_t len = sizeof(address);
    if (fd < 0) perror("runtime instances: socket(AF_INET loopback)");
    assert(fd >= 0);
    assert(!bind(fd, (struct sockaddr *)&address, len) && !listen(fd, 4));
    assert(!getsockname(fd, (struct sockaddr *)&address, &len));
    *port = ntohs(address.sin_port);
    return fd;
}
static uint16_t start(struct runner *r, uint16_t allowed)
{
    uint16_t port;
    int reservation = listen_local(&port);
    /* Same listener ID, rule ID and initial generation in both runtimes;
     * their distinct destination-port conditions must remain independent. */
    int n = snprintf(r->config, sizeof(r->config),
        "{\"prototype\":\"steer-linux-v1\",\"listeners\":[{\"id\":\"in\","
        "\"protocol\":\"socks\",\"listen\":{\"address\":\"127.0.0.1\",\"port\":%u},"
        "\"auth\":{\"type\":\"none\"}}],\"routing\":{\"default\":\"block\","
        "\"rules\":[{\"id\":\"local\",\"inbound\":\"in\",\"ports\":[%u,%u],\"action\":\"direct\"}]}}",
        port, allowed, allowed);
    assert(n > 0 && (size_t)n < sizeof(r->config));
    assert(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, r->channel));
    assert(!close(reservation));
    assert(!pthread_create(&r->thread, NULL, run, r));
    assert(receive_byte(r->channel[0], loop_now_ms() + IO_MS) == READY);
    return port;
}
static int socks(uint16_t port, uint16_t target, uint8_t expected)
{
    struct sockaddr_in addr = local(port);
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    int64_t deadline = loop_now_ms() + IO_MS;
    assert(fd >= 0);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr))) {
        int error;
        socklen_t len = sizeof(error);
        assert(errno == EINPROGRESS);
        wait_fd(fd, POLLOUT, deadline);
        assert(!getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) && !error);
    }
    uint8_t greet[] = {5, 1, 0}, choice[2];
    transfer(fd, greet, sizeof(greet), 1, deadline);
    transfer(fd, choice, sizeof(choice), 0, deadline);
    assert(choice[0] == 5 && choice[1] == 0);
    uint8_t request[] = {5, 1, 0, 1, 127, 0, 0, 1, (uint8_t)(target >> 8), (uint8_t)target}, response[10];
    transfer(fd, request, sizeof(request), 1, deadline);
    transfer(fd, response, sizeof(response), 0, deadline);
    assert(response[0] == 5 && response[1] == expected && response[2] == 0 && response[3] == 1);
    return fd;
}
static struct flow open_flow(uint16_t port, uint16_t target, int listener)
{
    struct flow flow = {.client = socks(port, target, 0)};
    wait_fd(listener, POLLIN, loop_now_ms() + IO_MS);
    flow.upstream = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    assert(flow.upstream >= 0);
    return flow;
}
static void frame(int fd, unsigned key, int sending, int64_t deadline)
{
    uint8_t expected[PAYLOAD], actual[PAYLOAD];
    /* Direction- and runtime-specific binary frames, larger than the relay buffer. */
    uint32_t state = key;
    for (size_t i = 0; i < sizeof(expected); ++i) {
        state = state * UINT32_C(1664525) + UINT32_C(1013904223);
        expected[i] = (uint8_t)(state >> 24);
    }
    transfer(fd, sending ? expected : actual, sizeof(expected), sending, deadline);
    if (!sending) assert(!memcmp(expected, actual, sizeof(expected)));
}
static void exchange(struct flow f, unsigned key, int64_t deadline)
{
    frame(f.client, key, 1, deadline);
    frame(f.upstream, key + 1, 1, deadline);
    frame(f.upstream, key, 0, deadline);
    frame(f.client, key + 1, 0, deadline);
}
static void concurrent(struct flow a, struct flow b)
{
    int64_t deadline = loop_now_ms() + IO_MS;
    frame(a.client, 11, 1, deadline); frame(b.client, 21, 1, deadline);
    frame(a.upstream, 12, 1, deadline); frame(b.upstream, 22, 1, deadline);
    frame(b.upstream, 21, 0, deadline); frame(a.upstream, 11, 0, deadline);
    frame(a.client, 12, 0, deadline); frame(b.client, 22, 0, deadline);
}
static void eof(int fd, int64_t deadline)
{
    uint8_t byte;
    wait_fd(fd, POLLIN, deadline);
    assert(recv(fd, &byte, sizeof(byte), 0) == 0);
    assert(!close(fd));
}
static int64_t request_stop(const struct runner *r)
{
    int64_t deadline = loop_now_ms() + STOP_MS;
    send_byte(r->channel[0], STOP, deadline);
    assert(receive_byte(r->channel[0], deadline) == 2);
    return deadline;
}
static void wait_quiet(const struct runner *r)
{
    int64_t deadline = loop_now_ms() + IO_MS;
    send_byte(r->channel[0], QUIET, deadline);
    assert(receive_byte(r->channel[0], deadline) == QUIET);
}
static void finish_stop(const struct runner *r, struct flow flow, int64_t deadline)
{
    send_byte(r->channel[0], RESUME, deadline);
    struct timespec until;
    assert(!clock_gettime(CLOCK_REALTIME, &until));
    int64_t left = deadline - loop_now_ms();
    assert(left > 0);
    until.tv_nsec += (long)(left % 1000) * 1000000L;
    until.tv_sec += left / 1000 + until.tv_nsec / 1000000000L;
    until.tv_nsec %= 1000000000L;
    assert(!pthread_timedjoin_np(r->thread, NULL, &until));
    assert(loop_now_ms() < deadline);
    eof(flow.client, deadline); eof(flow.upstream, deadline);
    assert(!close(r->channel[0]) && !close(r->channel[1]));
}
static unsigned count(const char *path)
{
    DIR *dir = opendir(path);
    struct dirent *entry;
    unsigned n = 0;
    assert(dir);
    errno = 0;
    while ((entry = readdir(dir))) n += entry->d_name[0] != '.';
    assert(!errno && !closedir(dir));
    return n;
}
static struct resources resources(void)
{
    struct resources r = {count("/proc/self/fd") - 1, count("/proc/self/task"), 0};
#ifdef STEER_RUNTIME_ASAN
    r.bytes = steer_lab_test_live_bytes();
#endif
    return r;
}
static void check_resources(struct resources baseline)
{
    /* A just joined; procfs can briefly enumerate an exiting task. */
    int64_t deadline = loop_now_ms() + STOP_MS;
    struct resources r;
    do {
        r = resources();
        if (r.fds == baseline.fds && r.threads == baseline.threads && r.bytes == baseline.bytes) return;
        const struct timespec delay = {0, 1000000L};
        (void)nanosleep(&delay, NULL);
    } while (loop_now_ms() < deadline);
    fprintf(stderr, "resources fd/thread/heap: %u/%u/%zu, expected %u/%u/%zu\n",
        r.fds, r.threads, r.bytes, baseline.fds, baseline.threads, baseline.bytes);
    assert(!"resources did not return to baseline");
}
int main(void)
{
    uint16_t target_a, target_b;
    struct runner a, b;
    struct resources initial = resources();
    int listener_a = listen_local(&target_a), listener_b = listen_local(&target_b);
    uint16_t port_b = start(&b, target_b);
    eof(socks(port_b, target_a, 2), loop_now_ms() + IO_MS);
    struct flow flow_b = open_flow(port_b, target_b, listener_b);
    /* B already has a live idle relay when the per-A baseline is sampled. */
    exchange(flow_b, 200, loop_now_ms() + IO_MS);
    wait_quiet(&b);
    struct resources baseline = resources();
    for (unsigned i = 0; i < CYCLES; ++i) {
        uint16_t port_a = start(&a, target_a);
        if (!i) eof(socks(port_a, target_b, 2), loop_now_ms() + IO_MS);
        struct flow flow_a = open_flow(port_a, target_a, listener_a);
        if (!i) concurrent(flow_a, flow_b);
        else exchange(flow_a, 100 + 2*i, loop_now_ms() + IO_MS);
        wait_quiet(&a);
        int64_t deadline = request_stop(&a);
        exchange(flow_b, 1000 + 2*i, deadline);
        finish_stop(&a, flow_a, deadline);
        wait_quiet(&b);
        check_resources(baseline);
    }
    exchange(flow_b, 2000, loop_now_ms() + IO_MS); /* still the same B flow */
    wait_quiet(&b);
    int64_t deadline = request_stop(&b);
    finish_stop(&b, flow_b, deadline);
    /* Both owners can be cancelling at once, with the original listener IDs
     * reused for the opposite policies. Resume the second owner first. */
    uint16_t new_a = start(&a, target_b);
    uint16_t new_b = start(&b, target_a);
    eof(socks(new_a, target_a, 2), loop_now_ms() + IO_MS);
    eof(socks(new_b, target_b, 2), loop_now_ms() + IO_MS);
    struct flow swapped_a = open_flow(new_a, target_b, listener_b);
    struct flow swapped_b = open_flow(new_b, target_a, listener_a);
    concurrent(swapped_a, swapped_b);
    wait_quiet(&a);
    wait_quiet(&b);
    int64_t deadline_a = request_stop(&a);
    int64_t deadline_b = request_stop(&b);
    finish_stop(&b, swapped_b, deadline_b);
    finish_stop(&a, swapped_a, deadline_a);
    assert(!close(listener_a) && !close(listener_b));
    check_resources(initial);
#ifdef STEER_RUNTIME_ASAN
    assert(!__lsan_do_recoverable_leak_check());
#endif
    printf("runtime instances: PASS (%u cycles + overlapping teardown, stop < %u ms, baseline fd/thread %u/%u"
#ifdef STEER_RUNTIME_ASAN
           ", heap %zu bytes; LSan clean"
#endif
           ")\n", CYCLES, STOP_MS, baseline.fds, baseline.threads
#ifdef STEER_RUNTIME_ASAN
           , baseline.bytes
#endif
           );
    return 0;
}
