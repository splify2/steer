/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "android_jni.h"
#include "ChannelTest.h"
#include <assert.h>
#include <pthread.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>

/* Set only for the thread simulating the host's onRevoke call. */
static _Thread_local struct steer_android_channel *current;

JNIEXPORT void JNICALL Java_ChannelTest_revokeInsideProtect(JNIEnv *env,jobject service) {
    (void)env;
    (void)service;
    assert(current && !steer_android_revoke(current));
    assert(steer_android_joined(current)!=0);
}

static void *worker(void *user) {
    struct xs_fd_options *o=user;
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    assert(fd>=0);
    assert(o->protect(o->arg,fd)!=0); /* false */
    assert(o->protect(o->arg,fd)!=0); /* Java exception */
    assert(!o->protect(o->arg,fd));
    current=o->arg;
    assert(o->protect(o->arg,fd)!=0); /* true, but revoked inside protect */
    current=NULL;
    struct pollfd wake={o->stop,POLLIN,0};
    assert(poll(&wake,1,0)==1 && (wake.revents&POLLIN));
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

struct pending {
    int (*protect)(void *, int);
    void *user;
    int stop;
};

static void *blocked(void *user) {
    struct pending *p=user;
    int fd=socket(AF_INET6,SOCK_DGRAM,0);
    assert(fd>=0);
    /* A true callback after onRevoke must not authorize this or a new dial. */
    assert(p->protect(p->user,fd)!=0);
    struct pollfd wake={p->stop,POLLIN,0};
    assert(poll(&wake,1,0)==1 && (wake.revents&POLLIN));
    assert(p->protect(p->user,fd)!=0);
    assert(!close(fd));
    return NULL;
}

JNIEXPORT void JNICALL Java_ChannelTest_race(JNIEnv *env,jobject service,jboolean awg) {
    jclass cls=(*env)->GetObjectClass(env,service);
    assert(cls);
    jmethodID revoke=(*env)->GetMethodID(env,cls,"ownerRevoke","()V");
    assert(revoke);
    (*env)->DeleteLocalRef(env,cls);
    int pair[2];
    assert(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,pair));
    struct steer_android_jni *b=steer_android_bind(env,service,pair[0]);
    struct steer_android_channel *c=steer_android_bound_channel(b);
    struct pending p;
    if (awg) {
        struct awg_fd_options o;
        assert(!steer_android_awg(c,&o));
        p=(struct pending){o.protect,o.arg,o.stop};
    } else {
        struct xs_fd_options o;
        assert(!steer_android_xs(c,&o));
        p=(struct pending){o.protect,o.arg,o.stop};
    }
    current=c;
    pthread_t thread;
    assert(!pthread_create(&thread,NULL,blocked,&p));
    (*env)->CallVoidMethod(env,service,revoke);
    assert(!(*env)->ExceptionCheck(env));
    current=NULL;
    assert(!pthread_join(thread,NULL));
    assert(!steer_android_joined(c));
    assert(!steer_android_unbind(env,b));
    assert(!close(pair[0]) && !close(pair[1]));
}
