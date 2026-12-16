/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "android_channel.h"
#ifdef NDEBUG
#error These tests require assertions
#endif
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <unistd.h>

struct test {
    struct steer_android_channel *channel;
    struct xs_fd_options xs;
    pthread_barrier_t barrier;
    atomic_int calls;
    int result, pause;
};

static int protect(void *user,int fd) {
    struct test *t=user;
    struct sockaddr_storage remote;
    socklen_t len=sizeof remote;
    assert(getpeername(fd,(struct sockaddr *)&remote,&len)<0 && errno==ENOTCONN);
    t->calls++;
    if (t->pause) {
        pthread_barrier_wait(&t->barrier);
        pthread_barrier_wait(&t->barrier);
    }
    return t->result;
}
static void *dial(void *user) {
    struct test *t=user;
    int fd=socket(AF_INET,SOCK_STREAM,0);
    assert(fd>=0);
    assert(t->xs.protect(t->xs.arg,fd)!=0);
    assert(!close(fd));
    return NULL;
}
/* Multiple provider workers can still hold a Java callback when the owner
 * receives onRevoke. A different grant must remain usable during teardown. */
static void overlap(void) {
    enum { WORKERS = 8 };
    struct test old={.result=1,.pause=1}, fresh={.result=1};
    pthread_t workers[WORKERS];
    struct awg_fd_options awg;
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,pair));
    old.channel=steer_android_create(pair[0],protect,&old);
    fresh.channel=steer_android_create(pair[1],protect,&fresh);
    assert(old.channel && fresh.channel);
    assert(!steer_android_xs(old.channel,&old.xs) && !steer_android_awg(fresh.channel,&awg));
    assert(!pthread_barrier_init(&old.barrier,NULL,WORKERS+1));
    for (unsigned i=0;i<WORKERS;i++) assert(!pthread_create(&workers[i],NULL,dial,&old));
    pthread_barrier_wait(&old.barrier);
    assert(old.calls==WORKERS && !steer_android_revoke(old.channel));
    assert(steer_android_joined(old.channel) && steer_android_destroy(old.channel));
    struct pollfd wake[2]={{old.xs.stop,POLLIN,0},{awg.stop,POLLIN,0}};
    assert(poll(wake,2,0)==1 && wake[0].revents==POLLIN && !wake[1].revents);
    int fd=socket(AF_INET6,SOCK_DGRAM,0);
    assert(fd>=0 && !awg.protect(awg.arg,fd));
    pthread_barrier_wait(&old.barrier);
    for (unsigned i=0;i<WORKERS;i++) assert(!pthread_join(workers[i],NULL));
    assert(!pthread_barrier_destroy(&old.barrier));
    assert(!steer_android_joined(old.channel) && !steer_android_destroy(old.channel));
    assert(!awg.protect(awg.arg,fd) && fresh.calls==2);
    assert(!steer_android_joined(fresh.channel) && !steer_android_destroy(fresh.channel));
    assert(!close(fd) && !close(pair[0]) && !close(pair[1]));
}

static void cycle(void) {
    struct test t={0};
    struct awg_fd_options awg;
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,pair));
    assert(!steer_android_create(pair[0],NULL,&t));
    t.channel=steer_android_create(pair[0],protect,&t);
    assert(t.channel && !steer_android_xs(t.channel,&t.xs));
    assert(steer_android_awg(t.channel,&awg) && steer_android_destroy(t.channel));
    assert(t.xs.tun!=pair[0] && (fcntl(t.xs.tun,F_GETFD)&FD_CLOEXEC));
    assert(write(pair[1],"x",1)==1);
    char packet;
    assert(read(t.xs.tun,&packet,1)==1 && packet=='x');
    assert(!pthread_barrier_init(&t.barrier,NULL,2));
    pthread_t thread;
    t.result=1; t.pause=1;
    assert(!pthread_create(&thread,NULL,dial,&t));
    pthread_barrier_wait(&t.barrier);
    assert(!steer_android_revoke(t.channel) && !steer_android_revoke(t.channel));
    assert(steer_android_joined(t.channel) && steer_android_destroy(t.channel));
    struct pollfd wake={t.xs.stop,POLLIN,0};
    assert(poll(&wake,1,0)==1 && wake.revents==POLLIN);
    pthread_barrier_wait(&t.barrier);
    assert(!pthread_join(thread,NULL));
    t.pause=0;
    dial(&t);
    assert(t.calls==1 && !pthread_barrier_destroy(&t.barrier));
    assert(!steer_android_joined(t.channel) && steer_android_xs(t.channel,&t.xs));
    assert(!steer_android_destroy(t.channel));
    assert(fcntl(pair[0],F_GETFD)>=0);
    t.channel=steer_android_create(pair[0],protect,&t);
    assert(t.channel && !steer_android_awg(t.channel,&awg));
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    assert(fd>=0 && !awg.protect(awg.arg,fd));
    t.result=0;
    assert(awg.protect(awg.arg,fd) && !close(fd));
    assert(!steer_android_joined(t.channel) && !steer_android_destroy(t.channel));
    assert(!close(pair[0]) && !close(pair[1]));
}
int main(void) {
    for(int i=0;i<64;i++) cycle();
    for(int i=0;i<32;i++) overlap();
    puts("PASS Android: 32 concurrent grants, 8 callbacks revoked together, independent AWG channel");
    puts("PASS Android channel: 64 revoke/protect races, TCP/UDP, AWG/xsteer options and borrowed descriptors");
    return 0;
}
