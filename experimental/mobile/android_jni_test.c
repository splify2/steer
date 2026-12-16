/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "android_jni.h"
#include "ChannelTest.h"
#include <assert.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

static void *worker(void *user) {
    struct xs_fd_options *o=user;
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    assert(fd>=0);
    assert(o->protect(o->arg,fd)!=0); /* false */
    assert(o->protect(o->arg,fd)!=0); /* Java exception */
    assert(!o->protect(o->arg,fd));
    assert(!close(fd));
    return NULL;
}
JNIEXPORT void JNICALL Java_ChannelTest_exercise(JNIEnv *env,jobject service) {
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,pair));
    struct steer_android_jni *b=steer_android_bind(env,service,pair[0]);
    struct steer_android_channel *c=steer_android_bound_channel(b);
    struct xs_fd_options o;
    assert(c && !steer_android_xs(c,&o));
    assert(steer_android_unbind(env,b)!=0);
    int fd=socket(AF_INET,SOCK_STREAM,0);
    assert(fd>=0 && !o.protect(o.arg,fd));
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,worker,&o));
    assert(!pthread_join(thread,NULL));
    assert(!steer_android_revoke(c));
    assert(o.protect(o.arg,fd)!=0 && !close(fd));
    assert(!steer_android_joined(c));
    assert(!steer_android_unbind(env,b));
    assert(!close(pair[0]) && !close(pair[1]));
}
