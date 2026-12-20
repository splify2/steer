/* Only the TUN descriptor and its address ioctls are synthetic. QUIC, CONNECT,
 * certificate pinning, IP datagrams and the production worker are real. */
#define _GNU_SOURCE
#include "pxmasque.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <poll.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <stdatomic.h>
static int remote = -1;
static atomic_int fail_addr;
int __wrap_open(const char *p, int flags, ...) {
    (void)flags;
    assert(!strcmp(p, "/dev/net/tun"));
    int s[2];
    assert(remote < 0 && !socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, s));
    remote = s[0];
    return s[1];
}
unsigned __wrap_if_nametoindex(const char *name) { return !strcmp(name, "fake0") ? 27 : 0; }
int __wrap_ioctl(int fd, unsigned long op, ...) {
    (void)fd;
    va_list ap;
    va_start(ap, op);
    struct ifreq *p = va_arg(ap, struct ifreq *);
    va_end(ap);
    if (op == TUNGETIFF)
        strcpy(p->ifr_name, "fake0");
    if (op == SIOCSIFADDR && fail_addr) {
        errno = EIO;
        return -1;
    }
    return 0;
}
static void prove(struct px_mq *t, uint64_t ticket, uint64_t prev, unsigned tag) {
    struct px_mq_stats s = {0};
    unsigned char p[28] = {0x45, 0, 0, 28}, r[28];
    p[9] = 1;
    p[12] = 172;
    p[13] = 16;
    p[15] = tag;
    p[16] = p[17] = p[18] = p[19] = 1;
    p[20] = 8;
    p[25] = tag;
    for (int i = 0; i < 160; i++) {
        px_mq_stats(t, &s);
        if (s.connected_ms && s.connected_ticket == ticket && s.generation > prev)
            break;
        usleep(25000);
    }
    assert(s.connected_ms && s.connected_ticket == ticket && s.generation > prev);
    assert(send(remote, p, sizeof p, 0) == sizeof p);
    struct pollfd f = {remote, POLLIN, 0};
    assert(poll(&f, 1, 3000) == 1 && recv(remote, r, sizeof r, 0) == sizeof r && !r[20] && r[25] == tag);
    struct px_mq_stats after;
    px_mq_stats(t, &after);
    assert(after.generation == s.generation && after.rx > s.rx && after.tx > s.tx);
}
int main(int argc, char **argv) {
    assert(argc == 2);
    struct px_mq_cfg old = {.dev = "fake0", .ep = "127.0.0.1", .v4 = "172.16.0.2", .port = atoi(argv[1])};
    char why[200];
    struct px_mq *t;
    assert(fread(old.spki, 1, sizeof old.spki, stdin) == sizeof old.spki && fread(old.priv, 1, 32, stdin) == 32);
    assert(!px_mq_start(&old, &t, why, sizeof why));
    prove(t, 1, 0, 2);
    struct px_mq_cfg next = old;
    next.priv[31] ^= 4;
    strcpy(next.v4, "172.16.0.3");
    uint64_t k = px_mq_reconfigure(t, &next);
    assert(k == 2);
    prove(t, k, 1, 3);
    /* Neither daemon acceptance, address failure nor a wrong server key can ACK a new generation. */
    fail_addr = 1;
    k = px_mq_reconfigure(t, &old);
    assert(k == 3);
    usleep(120000);
    struct px_mq_stats s;
    px_mq_stats(t, &s);
    assert(!s.connected_ms && !s.connected_ticket && s.generation == 2);
    fail_addr = 0;
    memset(next.spki, 0, sizeof next.spki);
    k = px_mq_reconfigure(t, &next);
    assert(k == 4);
    usleep(200000);
    px_mq_stats(t, &s);
    assert(!s.connected_ms && s.generation == 2);
    k = px_mq_reconfigure(t, &old);
    assert(k == 5);
    prove(t, k, 2, 2);
    next = old;
    next.mark++;
    assert(!px_mq_reconfigure(t, &next));
    px_mq_stop(t);
    close(remote);
    puts("same TUN: new-key CONNECT and traffic, two failed switches, verified old connection OK");
    return 0;
}
