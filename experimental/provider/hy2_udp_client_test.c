/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "hy2_tcp_client.h"
#include "hy2_datagram_backend_io.h"
#include <steer/draft/datagram_v1.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

static uint64_t now_ms(void) {
    struct timespec t;
    assert(!clock_gettime(CLOCK_MONOTONIC, &t));
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}
/* Count only the client process's FDs, excluding our own proc directory. */
static int fd_count(void) {
    DIR *dir = opendir("/proc/self/fd");
    assert(dir);
    int n = 0, self = dirfd(dir);
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] != '.' && atoi(entry->d_name) != self) n++;
    }
    assert(!errno && !closedir(dir));
    return n;
}

/* A fresh byte per flow and phase: a READY state or a stale echo is not enough. */
static void quota_echo(struct steer_hy2_udp *u, struct steer_hy2_tcp *t, uint8_t tag) {
    assert((u != NULL) != (t != NULL));
    struct pollfd fd = { u ? steer_hy2_udp_fd(u) : steer_hy2_tcp_fd(t), POLLIN, 0 };
    uint64_t end = now_ms() + 4000;
    int sent = 0;
    for (;;) {
        uint64_t now = now_ms();
        assert(now < end);
        enum steer_hy2_state state = u ? steer_hy2_udp_state(u) : steer_hy2_tcp_state(t);
        assert(state == STEER_HY2_OPENING || state == STEER_HY2_READY);
        if (state == STEER_HY2_READY) {
            if (!sent) {
                if (u) {
                    int rc = steer_hy2_udp_send(u, &tag, 1);
                    assert(rc == 0 || rc == -2);
                    sent = rc == 0;
                } else {
                    ssize_t rc = steer_hy2_tcp_write(t, &tag, 1);
                    assert(rc == 0 || rc == 1);
                    sent = rc == 1;
                }
            }
            uint8_t byte;
            ssize_t n = u ? steer_hy2_udp_receive(u, &byte, 1) : steer_hy2_tcp_read(t, &byte, 1);
            if (n == 1) { assert(sent && byte == tag); return; }
            assert(n == -2);
        }
        int ms = u ? steer_hy2_udp_timeout(u, now) : steer_hy2_tcp_timeout(t, now);
        if (ms < 0 || ms > 100) ms = 100;
        assert(poll(&fd, 1, ms) >= 0);
        if (u) steer_hy2_udp_drive(u, now_ms(), fd.revents != 0);
        else steer_hy2_tcp_drive(t, now_ms(), fd.revents != 0);
    }
}

static void quota_refused(struct steer_hy2_profile *p, uint16_t port, int udp) {
    uint64_t now = now_ms();
    int before = fd_count();
    if (udp) {
        struct steer_hy2_udp *extra = NULL;
        assert(steer_hy2_udp_open(p, 7, "127.0.0.1", port, now, now + 4000, &extra) && !extra);
    } else {
        struct steer_hy2_tcp *extra = NULL;
        assert(steer_hy2_tcp_open(p, 7, "127.0.0.1", port, now, now + 4000, &extra) && !extra);
    }
    assert(fd_count() == before);
}

static void profile_quota(struct steer_hy2_profile *p, uint16_t udp_port, uint16_t tcp_port,
                          unsigned limit) {
    assert(limit == 16 || limit == 24 || limit == 32);
    if (limit != 16) assert(!steer_hy2_profile_set_tcp_limit(p, limit));  /* 16 tests the default */
    struct steer_hy2_udp *u[16];
    struct steer_hy2_tcp *t[32 - 14];
    unsigned nu = 0, nt = 0;
    for (; nu < 16; nu++) {
        uint64_t now = now_ms();
        assert(!steer_hy2_udp_open(p, 7, "127.0.0.1", udp_port, now, now + 4000, &u[nu]));
        quota_echo(u[nu], NULL, (uint8_t)nu);
    }
    quota_refused(p, udp_port, 1);  /* UDP #17, even with TCP opt-in */
    steer_hy2_udp_destroy(u[--nu]);
    for (; nu + nt < limit; nt++) {
        uint64_t now = now_ms();
        assert(!steer_hy2_tcp_open(p, 7, "127.0.0.1", tcp_port, now, now + 4000, &t[nt]));
        quota_echo(NULL, t[nt], (uint8_t)(32 + nt));
        if (!nt) quota_refused(p, udp_port, 1);  /* 15 UDP + 1 TCP: shared live, not UDP count */
    }
    quota_refused(p, tcp_port, 0);
    steer_hy2_udp_destroy(u[--nu]);
    uint64_t now = now_ms();
    assert(!steer_hy2_tcp_open(p, 7, "127.0.0.1", tcp_port, now, now + 4000, &t[nt++]));
    quota_refused(p, tcp_port, 0);  /* release bought exactly one TCP slot */
    for (unsigned i = 0; i < nu; i++) quota_echo(u[i], NULL, (uint8_t)(64 + i));
    for (unsigned i = 0; i < nt; i++) quota_echo(NULL, t[i], (uint8_t)(96 + i));
    /* The mixed boundary admits UDP on its low side as well. */
    while (nt > 1) steer_hy2_tcp_destroy(t[--nt]);
    now = now_ms();  /* 14 UDP + 1 TCP */
    assert(!steer_hy2_udp_open(p, 7, "127.0.0.1", udp_port, now, now + 4000, &u[nu]));
    quota_echo(u[nu++], NULL, 128);
    quota_refused(p, udp_port, 1);
    while (nt) steer_hy2_tcp_destroy(t[--nt]);
    while (nu) steer_hy2_udp_destroy(u[--nu]);
}

/* Check the actual owner counter at each synchronous return, not just settled
 * STATUS. Use two paired identities so a per-profile cap cannot mask a leak. */
static void udp24_account(uint16_t upstream,const char *ca,const char *token,uint16_t port) {
    struct steer_hy2_udp_budget budget={0};
    struct steer_hy2_profile *tcp[2],*udp[2];
    struct steer_hy2_udp *held[23],*last,*extra;
    int idle=fd_count();
    for(unsigned i=0;i<2;i++) {
        assert(!steer_hy2_profile_prepare_pair(7+i,"127.0.0.1",upstream,"localhost",ca,token,&tcp[i],&udp[i]));
        assert(!steer_hy2_profile_expand_udp(udp[i],&budget));
    }
    assert(!steer_hy2_profile_destroy(tcp[0])); /* UDP outlives its sibling */
    uint64_t now=now_ms(),end=now+10000;
    for(unsigned i=0;i<23;i++) {
        assert(!steer_hy2_udp_open(udp[0],7,"127.0.0.1",port,now,end,&held[i]));
        assert(budget.live==i+1);
    }
    steer_hy2_profile_retire(udp[0]); /* retired generation still charges 23 */
    int at23=fd_count();
    struct rlimit saved,limit;
    assert(!getrlimit(RLIMIT_NOFILE,&saved)); limit=saved; limit.rlim_cur=0;
    for(unsigned i=0;i<3;i++) {
        assert(!setrlimit(RLIMIT_NOFILE,&limit));
        assert(steer_hy2_udp_open(udp[1],8,"127.0.0.1",port,now,end,&extra) && !extra);
        assert(!setrlimit(RLIMIT_NOFILE,&saved));
        assert(budget.live==23 && fd_count()==at23);
        assert(!steer_hy2_udp_open(udp[1],8,"127.0.0.1",port,now,end,&last));
        assert(budget.live==24 && steer_hy2_udp_state(last)==STEER_HY2_OPENING);
        steer_hy2_udp_drive(last,end,0); /* failed opening still owns native resources */
        assert(steer_hy2_udp_state(last)==STEER_HY2_TIMEOUT && budget.live==24);
        int at24=fd_count();
        assert(steer_hy2_udp_open(udp[1],8,"127.0.0.1",port,now,end,&extra) && !extra);
        assert(budget.live==24 && fd_count()==at24 && steer_hy2_profile_destroy(udp[1])==-1);
        steer_hy2_udp_destroy(last);
        assert(budget.live==23 && fd_count()==at23);
    }
    assert(!steer_hy2_profile_destroy(udp[1]) && !steer_hy2_profile_destroy(tcp[1]));
    for(unsigned i=23;i;i--) { steer_hy2_udp_destroy(held[i-1]); assert(budget.live==i-1); }
    assert(!steer_hy2_profile_destroy(udp[0]) && fd_count()==idle);
    puts("PASS native accounting: 3 failed opens at 23; opening/timeout=24, N+1 refused until destroy; 23 -> 0, FD restored");
}

int main(int argc, char **argv) {
    int quota = argc == 7 && !strcmp(argv[4], "quota");
    assert(argc == 5 || quota);
    int before = quota ? fd_count() : 0;
    const char *token = getenv("STEER_LAB_HY2_TOKEN");
    if (!strcmp(argv[4],"udp24-account")) {
        udp24_account((uint16_t)atoi(argv[1]),argv[2],token,(uint16_t)atoi(argv[3]));
        return 0;
    }
    struct steer_hy2_profile *profile = NULL;
    assert(!steer_hy2_profile_prepare(7, "127.0.0.1", (uint16_t)atoi(argv[1]),
                                       "localhost", argv[2], token, &profile));
    if (quota) {
        profile_quota(profile, (uint16_t)atoi(argv[3]), (uint16_t)atoi(argv[5]), (unsigned)atoi(argv[6]));
        assert(!steer_hy2_profile_destroy(profile));
        int after = fd_count();
        assert(after == before);
        printf("PASS tcp-limit=%s UDP#17 refused; UDP refused at 15U+1T; TCP N+1 refused before/after "
               "UDP-to-TCP replacement; all survivors echoed; client FDs %d->%d\n", argv[6], before, after);
        return 0;
    }
    uint64_t now = now_ms(), deadline = now + 3000;
    struct steer_hy2_udp *f = NULL;
    const char *target = getenv("STEER_TEST_UDP_TARGET");
    if (!target) target = "127.0.0.1";
    assert(steer_hy2_udp_open(profile, 6, target, (uint16_t)atoi(argv[3]), now, deadline, &f) && !f);
    if (!strcmp(argv[4], "domain")) {
        assert(steer_hy2_udp_open(profile, 7, target, (uint16_t)atoi(argv[3]), now, deadline, &f) && !f);
        assert(!steer_hy2_profile_destroy(profile));
        puts("PASS domain");
        return 0;
    }
    assert(!steer_hy2_udp_open(profile, 7, target, (uint16_t)atoi(argv[3]), now, deadline, &f));
    assert(steer_hy2_profile_destroy(profile));
    struct pollfd p = { steer_hy2_udp_fd(f), POLLIN, 0 };
    int sent = 0, success = !strcmp(argv[4], "success");
    uint8_t tx[1000], rx[1000];
    for (size_t i = 0; i < sizeof tx; i++) tx[i] = (uint8_t)(i * 17u);
    uint64_t end = now + 7000;
    for (;;) {
        enum steer_hy2_state state = steer_hy2_udp_state(f);
        if (state == STEER_HY2_READY) {
            assert(success);
            if (!sent) {
                uint32_t status, bytes;
                assert(!steer_hy2_udp_test_inject(f, NULL, 0));
                assert(steer_hy2_datagram_receive_attempt(f, rx, sizeof rx, &status, &bytes));
                assert(status == STEER_PV1_OK && bytes == 0);
                assert(steer_hy2_udp_receive(f, rx, sizeof rx) == -2);
                assert(!steer_hy2_udp_test_inject(f, tx, sizeof tx));
                assert(steer_hy2_udp_receive(f, rx, 1) == -1);
                assert(steer_hy2_datagram_receive_attempt(f, rx, 1, &status, &bytes));
                assert(status == STEER_PV1_RESOURCE_EXHAUSTED && bytes == 0);
                assert(steer_hy2_udp_receive(f, rx, sizeof rx) == -2);
                assert(steer_hy2_udp_send(f, tx, 0) == 0);
                assert(steer_hy2_udp_send(f, tx, sizeof tx + 1) == -1);
                assert(!steer_hy2_udp_send(f, tx, sizeof tx));
                sent = 1;
            }
            ssize_t n = steer_hy2_udp_receive(f, rx, 1);
            if (n == -1) {
                n = steer_hy2_udp_receive(f, rx, sizeof rx);
                assert(n == (ssize_t)sizeof tx && !memcmp(tx, rx, sizeof tx));
                assert(steer_hy2_udp_receive(f, rx, sizeof rx) == -2);
                break;
            }
            assert(n == -2);
        } else if (state != STEER_HY2_OPENING) {
            assert(!success);
            if (!strcmp(argv[4], "no-udp")) assert(state == STEER_HY2_REJECTED);
            else if (!strcmp(argv[4], "timeout")) assert(state == STEER_HY2_TIMEOUT);
            else abort();
            assert(steer_hy2_udp_send(f, tx, sizeof tx) == -1);
            break;
        }
        now = now_ms(); assert(now < end);
        int timeout = steer_hy2_udp_timeout(f, now);
        if (timeout < 0 || timeout > 500) timeout = 500;
        assert(poll(&p, 1, timeout) >= 0);
        steer_hy2_udp_drive(f, now_ms(), p.revents != 0);
    }
    steer_hy2_profile_retire(profile);
    struct steer_hy2_udp *late = NULL;
    assert(steer_hy2_udp_open(profile, 7, target, (uint16_t)atoi(argv[3]),
                               now_ms(), now_ms() + 1000, &late) && !late);
    steer_hy2_udp_destroy(f);
    assert(!steer_hy2_profile_destroy(profile));
    printf("PASS %s\n", argv[4]);
    return 0;
}
