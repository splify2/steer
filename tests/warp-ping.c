/* Синтетические часы и очередь ICMP. Сокеты и сеть не нужны. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "wbping.h"

static int64_t elapsed;
static time_t origin;
static int pending, fail_first;
static struct icmphdr echo;
static struct in_addr src;
int __wrap_clock_gettime(clockid_t id, struct timespec *t) {
    assert(id == CLOCK_MONOTONIC);
    t->tv_sec = origin + elapsed / 1000;
    t->tv_nsec = elapsed % 1000 * 1000000;
    return 0;
}
int __wrap_socket(int family, int type, int proto) {
    assert(family == AF_INET && (type & SOCK_RAW) && proto == IPPROTO_ICMP);
    return 42;
}
int __wrap_close(int fd) { assert(fd == 42); return 0; }
ssize_t __wrap_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *to, socklen_t len) {
    (void)flags;
    assert(fd == 42 && len == sizeof(struct sockaddr_in) && n >= sizeof echo);
    memcpy(&echo, buf, sizeof echo);
    src = ((const struct sockaddr_in *)to)->sin_addr;
    unsigned seq = ntohs(echo.un.echo.sequence);
    if (!seq && fail_first) { errno = ENOBUFS; return -1; }
    pending = seq == (unsigned)fail_first;
    return n;
}
int __wrap_poll(struct pollfd *p, nfds_t n, int ms) {
    assert(n == 1 && p->fd == 42 && ms >= 10 && ms <= 900);
    elapsed += pending ? 10 : ms;
    return pending;
}
ssize_t __wrap_recv(int fd, void *buf, size_t n, int flags) {
    (void)flags;
    struct iphdr ip = {.version = 4, .ihl = 5, .protocol = IPPROTO_ICMP, .saddr = src.s_addr};
    assert(fd == 42 && n >= sizeof ip + sizeof echo);
    if (!pending) { errno = EAGAIN; return -1; }
    pending = 0;
    echo.type = ICMP_ECHOREPLY;
    memcpy(buf, &ip, sizeof ip);
    memcpy((char *)buf + sizeof ip, &echo, sizeof echo);
    return sizeof ip + sizeof echo;
}
/* В сборке с санитайзерами glibc может вызвать проверяемый вариант напрямую. */
int __wrap___poll_chk(struct pollfd *p, nfds_t n, int ms, size_t bytes) {
    assert(n <= bytes / sizeof *p);
    return __wrap_poll(p, n, ms);
}
ssize_t __wrap___recv_chk(int fd, void *b, size_t n, size_t cap, int flags) {
    assert(n <= cap);
    return __wrap_recv(fd, b, n, flags);
}
int main(void) {
    struct wb_ping r;
    fail_first = 1;
    assert(!wb_ping_burst("192.0.2.1", 5, 200, 900, &r));
    assert(r.sent == 4 && r.got == 1 && r.rtt == 10 && r.loss == 75);
    int torn = r.torn;
    if (!torn) fprintf(stderr, "FAIL ICMP: пропущен обрыв после ошибки отправки\n");
    /* Начинаем перед переполнением знакового long в микросекундах. */
    fail_first = 0;
    origin = LONG_MAX / 1000000;
    elapsed = LONG_MAX % 1000000 / 1000;
    assert(!wb_ping_burst("192.0.2.1", 4, 200, 900, &r));
    assert(r.sent == 4 && r.got == 1 && r.rtt == 10 && r.torn && r.loss == 75);
    if (!torn) return 1;
    puts("PASS ICMP: время, ошибки отправки, потери и обрыв");
}
