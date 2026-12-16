/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "android_channel.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

struct test {
    struct steer_android_channel *channel;
    struct xs_fd_options xs;
    pthread_barrier_t barrier;
    int calls, result, pause;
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
    puts("PASS Android channel: 64 revoke/protect races, TCP/UDP, AWG/xsteer options and borrowed descriptors");
    return 0;
}
