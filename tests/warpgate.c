#define _GNU_SOURCE
#include "ownergate.h"
#include "wbtask.h"
#include "wbcontrol.h"
#include <assert.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
/* Real descriptor transfer, process-owned lock and reply generations. */
int main(void) {
    for (int fault = 0; fault < 4; fault++) {
        int sv[2], sync[2];
        assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv) && !pipe(sync));
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            close(sv[0]);
            close(sync[0]);
            struct og_request q = {.magic = OG_MAGIC, .op = OG_REFRESH, .generation = 9, .member = "cf.1"};
            memset(q.rev, 'a', 32);
            memset(q.job, 'b', 32);
            int lease = -1;
            int rc = wb_gate(sv[1], &q, &lease);
            assert(rc == (fault == 0 ? OG_OK : fault == 1 ? OG_STALE : OG_LOST));
            assert((lease >= 0) == !fault);
            if (lease >= 0)
                close(lease);
            _exit(0);
        }
        close(sv[1]);
        close(sync[1]);
        char buf[CMSG_SPACE(2 * sizeof(int))];
        struct og_request q;
        struct iovec i = {&q, sizeof q};
        struct msghdr m = {.msg_iov = &i, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
        assert(recvmsg(sv[0], &m, 0) == sizeof q && og_valid(&q));
        struct cmsghdr *c = CMSG_FIRSTHDR(&m);
        assert(c && c->cmsg_len == CMSG_LEN(2 * sizeof(int)));
        int f[2];
        memcpy(f, CMSG_DATA(c), sizeof f);
        assert(og_held(f[1], child));
        struct og_ack a = {
            .magic = OG_MAGIC, .result = fault == 1 ? OG_STALE : OG_OK, .generation = q.generation + (fault == 2)};
        strcpy(a.job, q.job);
        if (fault != 3)
            assert(send(f[0], &a, sizeof a, 0) == sizeof a);
        close(f[0]);
        int st;
        assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && !WEXITSTATUS(st));
        assert(!og_held(f[1], child));
        close(sync[0]);
        close(f[1]);
        close(sv[0]);
    }
    int accepted = 0;
    for (int work = 0; work <= 1; work++) {
        int sv[2];
        assert(!socketpair(AF_UNIX, SOCK_SEQPACKET, 0, sv));
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            close(sv[0]);
            unsigned char changed[256];
            struct wb_work job = {.dir = sv[1], .active = sv[1]};
            int rc = work ? wb_dispatch(sv[1], sv[1], &job) : wb_owner_request(sv[1], sv[1], 1, changed);
            _exit(rc != -1);
        }
        close(sv[1]);
        int lease, slot, peer = wb_owner_receive(sv[0], &lease);
        struct wb_work job;
        assert(peer >= 0 && wb_take(peer, &job, &slot) == work);
        if (work) { close(job.dir); close(job.active); }
        char reply[257] = {'A'};
        int len = work ? 2 : 257;
        assert(send(peer, reply, len, 0) == len);
        close(peer);
        close(lease);
        close(sv[0]);
        int st;
        assert(waitpid(child, &st, 0) == child && WIFEXITED(st));
        accepted += WEXITSTATUS(st);
    }
    fprintf(stderr, "Лишние байты в ответе владельца приняты %d раз\n", accepted);
    assert(!accepted);
    puts("PASS owner gate: lease owner/death, stale revision, wrong generation, "
         "lost ACK");
}
