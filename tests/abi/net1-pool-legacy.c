/* Compile ONLY with the frozen net1 1.6.3 headers, and link against that
 * provider. Both old and candidate providers must carry the datagram using
 * the same already linked binary. Replace just the TUN with a socketpair. */
#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <netdb.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include "pool.h"
#include "s2pnet.h"

_Static_assert(S2P_NET_ABI_MINOR == 5, "use frozen headers");
static int tun[2], fake_tun = -1;

int open(const char *path, int flags, ...) {
    if (!strcmp(path, "/dev/net/tun")) {
        assert(fake_tun == -1);
        return fake_tun = dup(tun[1]);
    }
    int (*real_open)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
    assert(real_open);
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode_t mode = va_arg(args, mode_t);
        va_end(args);
        return real_open(path, flags, mode);
    }
    return real_open(path, flags);
}

int ioctl(int fd, unsigned long req, ...) {
    if (fd == fake_tun && req == TUNSETIFF) return 0;
    /* Don't let queue_noqueue act on a host interface, even if its name
     * happens to match our fake device. Tests supply a no-op `ip` as well. */
    errno = ENODEV;
    return -1;
}

/* net1 starts a best-effort geo lookup after publishing the active slot.
 * It is unrelated to the ABI test; don't let it send even a DNS query. */
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    (void)node; (void)service; (void)hints;
    *res = NULL;
    return EAI_NONAME;
}

static const char name[] = "legacy node";
static const char *node_name(const void *p) { assert(p == name); return p; }
static const char *err_text(int rc) { (void)rc; return "fixture error"; }
static void describe(const void *p, char *out, size_t n) { snprintf(out, n, "%s", node_name(p)); }
static int probe(const void *p, int t, char *why, size_t n) {
    assert(p == name && t == 8);
    if (n) why[0] = 0;
    return 0;
}
struct sess { int fd[2]; };
static void sess_clear(void *p) { *(struct sess *)p = (struct sess){{-1, -1}}; }
static void sess_close(void *p) {
    struct sess *s = p;
    if (s->fd[0] >= 0) { close(s->fd[0]); close(s->fd[1]); }
    sess_clear(p);
}
static int sess_connect(const void *p, void *s, int timeout) {
    assert(p == name && timeout > 0);
    return socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ((struct sess *)s)->fd);
}
static int sess_fd(const void *s) { return ((const struct sess *)s)->fd[0]; }
static int sess_has_data(const void *s) { (void)s; return 0; }
static int flow_open(const void *p, void *s, const struct flow_key *k, int udp) {
    (void)s; (void)k;
    assert(p == name && udp);
    return 0;
}
static size_t frame(const unsigned char *p, size_t n, unsigned char *out, size_t cap) {
    assert(n <= cap); memcpy(out, p, n); return n;
}
static int sess_send(const void *p, void *s, const struct flow_key *k, int udp, const unsigned char *d, size_t n) {
    (void)k;
    assert(p == name && udp && n == 4 && !memcmp(d, "ping", n));
    return send(((struct sess *)s)->fd[1], "pong", 4, 0) == 4 ? SEND_OK : SEND_FATAL;
}
static int sess_read(void *s, unsigned char *b, size_t cap, const unsigned char **d, size_t *n) {
    ssize_t r = recv(sess_fd(s), b, cap, 0);
    *n = 0;
    if (r < 0) return errno == EAGAIN ? 0 : -1;
    *d = b; *n = (size_t)r;
    return 0;
}
static int deliver(const void *p, void *s, int udp, const unsigned char *d, size_t n,
                   dialer_emit_fn emit, void *arg) {
    (void)s;
    assert(p == name && udp);
    return emit(arg, d, n);
}
static const struct dialer_ops ops = {
    .name = "legacy ABI", .caps = DC_UDP_OWN, .sess_size = sizeof(struct sess),
    .peer = node_name, .describe = describe, .strerror = err_text, .connect = sess_connect,
    .clear = sess_clear, .close = sess_close, .fd = sess_fd, .has_data = sess_has_data,
    .flow_open = flow_open, .send = sess_send, .dgram_frame = frame, .read = sess_read, .deliver = deliver,
};

/* A read beyond either legacy object faults instead of reading padding from
 * a benign static allocation in the fixture. */
static void *guarded(const void *src, size_t n) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    assert(n <= page);
    unsigned char *p = mmap(NULL, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(p != MAP_FAILED && mprotect(p + page, page, PROT_NONE) == 0);
    memcpy(p + page - n, src, n);
    assert(mprotect(p, page, PROT_READ) == 0);
    return p + page - n;
}

int main(void) {
    const struct s2p_net_abi *abi = s2p_net_abi();
    assert(s2p_net_fingerprint_calc() == UINT64_C(0x3eaa55ce2b68a813));
    assert(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, tun) == 0);
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        alarm(7);
        close(tun[0]);
        const struct tun_out out = { .name = "legacy", .device = "net1-abi-test" };
        const struct pool_proto proto = { .ops = &ops, .probe = probe, .name = node_name };
        const int node = 0;
        const struct pool_cfg cfg = {
            .proto = guarded(&proto, sizeof(proto)), .nodes = name, .stride = sizeof(name),
            .sel = &node, .sel_n = 1, .first = 0, .checked = 1, .active = 1, .interval_s = 60,
        };
        _exit(pool_run(&out, guarded(&cfg, sizeof(cfg)), NULL, NULL));
    }
    close(tun[1]);
    const unsigned char packet[] = {
        0x45,0,0,32, 0,0,0,0, 64,17,0,0, 192,0,2,1, 192,0,2,2,
        0x34,0x56,0x12,0x34, 0,12,0,0, 'p','i','n','g',
    };
    int ok = send(tun[0], packet, sizeof(packet), 0) == sizeof(packet);
    struct pollfd p = { .fd = tun[0], .events = POLLIN };
    unsigned char reply[64];
    ok = ok && poll(&p, 1, 5000) == 1 && recv(tun[0], reply, sizeof(reply), MSG_DONTWAIT) == sizeof(packet);
    ok = ok && reply[9] == 17 && !memcmp(reply + 12, packet + 16, 4) && !memcmp(reply + 16, packet + 12, 4) &&
         !memcmp(reply + 20, packet + 22, 2) && !memcmp(reply + 22, packet + 20, 2) && !memcmp(reply + 28, "pong", 4);
    int status;
    kill(pid, SIGKILL);
    assert(waitpid(pid, &status, 0) == pid);
    if (!ok) { fprintf(stderr, "legacy pool_run: no UDP reply, child status=%d\n", status); return 1; }
    printf("PASS legacy pool_run: UDP ping/pong via net1 %s (ABI %u.%u, fingerprint %016llx)\n",
           abi->version, abi->major, abi->minor, (unsigned long long)abi->fingerprint);
    return 0;
}
