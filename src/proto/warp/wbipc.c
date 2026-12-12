#define _GNU_SOURCE
#include "wbcontrol.h"
#include "wbtask.h"
#include <errno.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* A separate seqpacket pair per request: a lost response cannot be mistaken
 * for the next job's ACK. Only the serialized ctl worker has the send end. */
static int send_rights(int fd, const void *data, size_t len, int a, int b) {
    struct iovec v = {(void *)data, len};
    union {
        struct cmsghdr align;
        char data[CMSG_SPACE(2 * sizeof(int))];
    } buf;
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = buf.data, .msg_controllen = sizeof buf.data};
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(2 * sizeof(int));
    int rights[] = {a, b};
    memcpy(CMSG_DATA(c), rights, sizeof rights);
    return sendmsg(fd, &m, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len ? 0 : -1;
}
static int ask(int fd, int lease, int slot, unsigned char changed[256], const struct wb_work *w) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
        return -1;
    int rc = -1;
    if (!send_rights(fd, "R", 1, pair[1], lease) &&
        (w ? !send_rights(pair[0], &w->t, sizeof w->t, w->dir, w->active)
           : send(pair[0], &slot, sizeof slot, MSG_NOSIGNAL) == sizeof slot)) {
        close(pair[1]);
        pair[1] = -1;
        struct pollfd p = {pair[0], POLLIN, 0};
        if (poll(&p, 1, WB_OWNER_ACK_MS) > 0) {
            if (w) {
                char ack;
                if (recv(pair[0], &ack, 1, MSG_DONTWAIT | MSG_TRUNC) == 1)
                    rc = ack == 'A' ? 0 : ack == 'B' ? 1 : ack == 'T' ? 2 : -1;
            } else {
                ssize_t n = recv(pair[0], changed, 256, MSG_DONTWAIT | MSG_TRUNC);
                if (n == 256)
                    rc = 0;
                else if (n == 1 && changed[0] == 'B')
                    rc = 1;
                else if (n == 1 && changed[0] == 'T')
                    rc = 2;
            }
        }
    }
    close(pair[0]);
    if (pair[1] >= 0)
        close(pair[1]);
    return rc;
}
int wb_owner_request(int fd, int lease, int slot, unsigned char changed[256]) {
    return ask(fd, lease, slot, changed, NULL);
}
int wb_dispatch(int fd, int lease, const struct wb_work *work) { return ask(fd, lease, 0, NULL, work); }
static int take(int fd, void *data, size_t size, int rights[2], int *nrights) {
    struct iovec v = {data, size};
    union {
        struct cmsghdr align;
        char data[CMSG_SPACE(2 * sizeof(int))];
    } buf;
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = buf.data, .msg_controllen = sizeof buf.data};
    ssize_t n = recvmsg(fd, &m, MSG_CMSG_CLOEXEC);
    if (n < 0)
        return -1;
    int used = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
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
    *nrights = used;
    return m.msg_flags & (MSG_TRUNC | MSG_CTRUNC) ? -1 : (int)n;
}
int wb_owner_receive(int fd, int *lease) {
    char tag;
    int rights[2], used = 0, n = take(fd, &tag, 1, rights, &used);
    if (n == 1 && tag == 'R' && used == 2) {
        *lease = rights[1];
        return rights[0];
    }
    while (used)
        close(rights[--used]);
    return -1;
}
int wb_take(int peer, struct wb_work *w, int *slot) {
    int rights[2], used = 0, n = take(peer, &w->t, sizeof w->t, rights, &used);
    if (n == sizeof(int) && !used) {
        memcpy(slot, &w->t, sizeof(int));
        return 0;
    }
    if (n == sizeof w->t && used == 2) {
        w->dir = rights[0];
        w->active = rights[1];
        return 1;
    }
    while (used)
        close(rights[--used]);
    return -1;
}

#include "ownergate.h"
#include <sys/mman.h>
int wb_gate_info(int fd, const struct og_request *q, int *lease, struct og_ack *info) {
    *lease = -1;
    int pair[2];
    if (!og_valid(q) || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
        return OG_IO;
    int l = memfd_create("warp-switch", MFD_CLOEXEC), rc = OG_IO;
    if (l >= 0 && !owner_lock(l, 1, F_WRLCK) && !send_rights(fd, q, sizeof *q, pair[1], l)) {
        close(pair[1]);
        pair[1] = -1;
        rc = OG_LOST;
        struct pollfd p = {pair[0], POLLIN, 0};
        struct og_ack a;
        if (poll(&p, 1, 2000) > 0 && recv(pair[0], &a, sizeof a, MSG_DONTWAIT | MSG_TRUNC) == sizeof a &&
            a.magic == OG_MAGIC && a.result <= OG_LOST && a.generation == q->generation && !memcmp(q->job, a.job, 33)) {
            rc = a.result;
            if (info)
                *info = a;
        }
    }
    if (rc == OG_OK)
        *lease = l;
    else if (l >= 0)
        close(l);
    close(pair[0]);
    if (pair[1] >= 0)
        close(pair[1]);
    return rc;
}

int wb_gate(int fd, const struct og_request *q, int *lease) { return wb_gate_info(fd, q, lease, NULL); }
