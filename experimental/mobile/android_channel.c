/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "android_channel.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <unistd.h>

struct steer_android_channel {
    pthread_mutex_t lock;
    int packet, stop, active, revoked;
    unsigned callbacks;
    steer_android_protect_fn protect;
    void *user;
};

struct steer_android_channel *steer_android_create(int fd, steer_android_protect_fn protect, void *user) {
    if (!protect || fd < 0) return NULL;
    int packet = fcntl(fd,F_DUPFD_CLOEXEC,3);
    if (packet < 0) return NULL;
    int flags = fcntl(packet,F_GETFL);
    if (flags < 0 || !(flags & O_NONBLOCK)) {
        close(packet);
        return NULL;
    }
    struct steer_android_channel *c = calloc(1,sizeof *c);
    if (!c || pthread_mutex_init(&c->lock,NULL)) {
        close(packet);
        free(c);
        return NULL;
    }
    c->packet=packet;
    c->stop=eventfd(0,EFD_CLOEXEC|EFD_NONBLOCK);
    if (c->stop < 0) {
        close(packet);
        pthread_mutex_destroy(&c->lock);
        free(c);
        return NULL;
    }
    c->protect=protect;
    c->user=user;
    return c;
}

static int prepare_socket(void *arg, int socket_fd) {
    struct steer_android_channel *c=arg;
    pthread_mutex_lock(&c->lock);
    if (!c->active || c->revoked || socket_fd<0) {
        pthread_mutex_unlock(&c->lock);
        return -1;
    }
    c->callbacks++;
    pthread_mutex_unlock(&c->lock);
    /* A Java callback may synchronously trigger revocation on this thread. */
    int protected=c->protect(c->user,socket_fd);
    pthread_mutex_lock(&c->lock);
    c->callbacks--;
    int ok=protected==1 && !c->revoked;
    pthread_mutex_unlock(&c->lock);
    return ok ? 0 : -1;
}
static int start(struct steer_android_channel *c) {
    if (!c) return -1;
    pthread_mutex_lock(&c->lock);
    int ok=!c->active && !c->revoked;
    if (ok) c->active=1;
    pthread_mutex_unlock(&c->lock);
    return ok ? 0 : -1;
}
int steer_android_awg(struct steer_android_channel *c, struct awg_fd_options *out) {
    if (!out || start(c)) return -1;
    *out=(struct awg_fd_options){.tun=c->packet,.stop=c->stop,.network=-1,
                                .protect=prepare_socket,.arg=c};
    return 0;
}
int steer_android_xs(struct steer_android_channel *c, struct xs_fd_options *out) {
    if (!out || start(c)) return -1;
    *out=(struct xs_fd_options){.tun=c->packet,.stop=c->stop,.protect=prepare_socket,.arg=c};
    return 0;
}
int steer_android_revoke(struct steer_android_channel *c) {
    if (!c) return -1;
    int rc=0;
    pthread_mutex_lock(&c->lock);
    if (!c->revoked) {
        uint64_t value=1;
        ssize_t n;
        do n=write(c->stop,&value,sizeof value); while (n<0 && errno==EINTR);
        if (n==(ssize_t)sizeof value || (n<0 && errno==EAGAIN)) c->revoked=1;
        else rc=-1;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}
int steer_android_joined(struct steer_android_channel *c) {
    if (steer_android_revoke(c)) return -1;
    pthread_mutex_lock(&c->lock);
    int ok=c->active && !c->callbacks;
    if (ok) c->active=0;
    pthread_mutex_unlock(&c->lock);
    return ok ? 0 : -1;
}
int steer_android_destroy(struct steer_android_channel *c) {
    if (!c) return -1;
    pthread_mutex_lock(&c->lock);
    int busy=c->active || c->callbacks;
    pthread_mutex_unlock(&c->lock);
    if (busy) return -1;
    close(c->packet);
    close(c->stop);
    pthread_mutex_destroy(&c->lock);
    free(c);
    return 0;
}
