/* Обмен IPv4 в xtun с клиентом Go через настоящий хаб на петле, без системного TUN. */
#include <arpa/inet.h>
#include <poll.h>
#include <string.h>
#include <unistd.h>
#include "xschannel.h"
#include "xswire.h"

int main(int argc, char **argv) {
    struct xs_conf c;
    struct xs_secrets sec;
    struct xs_session s;
    char err[256];
    if (argc != 2 || xs_conf_load(argv[1], XS_ROLE_SPOKE, &c, &sec, err, sizeof err) ||
        c.addr != 0x0a4d0003 || strcmp(c.peer[0].endpoint, "127.0.0.1")) return 1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                             .sin_port = htons(c.peer[0].endpoint_port) };
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (void *)&a, sizeof a) ||
        xs_session_start(&s, fd, &c, &sec, 0, XS_TUN, 0)) return 2;
    xs_conf_wipe(&sec);
    uint8_t ip[] = {0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17, 0x66, 0x33, 10, 77, 0, 3,
                    10, 77, 0, 2, 4, 0, 4, 1, 0, 8, 0, 0};
    if (xs_session_send(&s, 1, 0, ip, sizeof ip)) return 3;
    /* На обратном пути хаб уменьшает TTL и обновляет сумму. */
    ip[8] = 63;
    ip[10] = 0x67;
    ip[15] = 2;
    ip[19] = 3;
    for (;;) {
        uint8_t op, *p;
        uint32_t id;
        size_t n;
        int rc = xs_session_recv(&s, &op, &id, &p, &n);
        if (rc < 0) return 4;
        if (!rc) {
            struct pollfd f = { .fd = fd, .events = POLLIN };
            if (poll(&f, 1, 4000) <= 0) return 5;
            continue;
        }
        if (n && (p[0] == XS_CTL_PROBE || p[0] == XS_CTL_MTU)) continue;
        if (op != 1 || id || n != sizeof ip || memcmp(p, ip, n)) return 6;
        break;
    }
    xs_session_stop(&s);
    close(fd);
    return 0;
}
