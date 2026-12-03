#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "wbcontrol.h"

/* A separate seqpacket pair per request: a lost response cannot be mistaken
 * for the next job's ACK. Only the serialized ctl worker has the send end. */
int wb_owner_request(int fd, int lease, int slot, unsigned char changed[256]) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair)) return -1;
    char tag = 'R';
    struct iovec v = {&tag, 1};
    union {
        struct cmsghdr align;
        char data[CMSG_SPACE(2 * sizeof(int))];
    } buf;
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = buf.data, .msg_controllen = sizeof buf.data};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(2 * sizeof(int));
    int rights[] = {pair[1], lease};
    memcpy(CMSG_DATA(c), rights, sizeof rights);
    int rc = -1;
    if (sendmsg(fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL) == 1 &&
        send(pair[0], &slot, sizeof slot, MSG_NOSIGNAL) == sizeof slot) {
        close(pair[1]);
        pair[1] = -1;
        struct pollfd p = {pair[0], POLLIN, 0};
        if (poll(&p, 1, 1000) > 0 && recv(pair[0], changed, 256, MSG_DONTWAIT) == 256) rc = 0;
    }
    close(pair[0]);
    if (pair[1] >= 0) close(pair[1]);
    return rc;
}
int wb_owner_receive(int fd, int *lease) {
    char tag;
    struct iovec v = {&tag, 1};
    union {
        struct cmsghdr align;
        char data[CMSG_SPACE(2 * sizeof(int))];
    } buf;
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = buf.data, .msg_controllen = sizeof buf.data};
    ssize_t n = recvmsg(fd, &m, MSG_CMSG_CLOEXEC);
    if (n < 0) return -1;
    int rights[2], used = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
        size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int received;
            memcpy(&received, CMSG_DATA(c) + i * sizeof(int), sizeof received);
            if (used < 2)
                rights[used++] = received;
            else
                close(received);
        }
    }
    if (n == 1 && tag == 'R' && !(m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) && used == 2) {
        *lease = rights[1];
        return rights[0];
    }
    while (used)
        close(rights[--used]);
    return -1;
}
