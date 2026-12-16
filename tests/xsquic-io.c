/* Нижняя сторона ngtcp2 для стенда в памяти. Единственное направление
 * ведёт в SOCK_DGRAM на fd 3. Адреса нужны только как идентификаторы пути.
 * Нет IP, сегментации и склейки ядром. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>
#include "quic.h"

/* Воспроизводим вытеснение насоса между EOF локальной пары и CONNECTION_CLOSE. */
void __real_qc_close(struct qc *, uint64_t);
void __wrap_qc_close(struct qc *q, uint64_t code) {
    if (getenv("XS_DELAY_CLOSE")) usleep(50000);
    __real_qc_close(q, code);
}

#include <stdatomic.h>
static int udp=-1,tcp=-1;
static _Thread_local int prepared=-1;
static _Atomic int next=3;
int test_protect(void *arg,int fd) {
    (void)arg;
    prepared=fd;
    return 0;
}
int __real_getsockopt(int,int,int,void *,socklen_t *);
int __wrap_getsockopt(int fd,int level,int name,void *v,socklen_t *len) {
    if (level==SOL_SOCKET && name==SO_TYPE) return __real_getsockopt(fd,level,name,v,len);
    if ((!getenv("XS_CHAIN") && fd!=tcp) || level!=SOL_SOCKET || name!=SO_ERROR || *len!=sizeof(int)) return -1;
    *(int *)v=0;
    return 0;
}
int __wrap_socket(int family, int type, int proto) {
    (void)proto;
    if (getenv("XS_CHAIN")) {
        int id=next++;
        if (id>=15) abort();
        return dup(id);
    }
    if (family==AF_INET && (type&SOCK_STREAM) && tcp<0) return tcp=dup(3);
    if (family!=AF_INET || !(type&SOCK_DGRAM) || udp>=0) { errno=EINVAL; return -1; }
    /* Чёрная дыра UDP. Удалённый конец остаётся открытым, ответа нет. */
    if (getenv("XS_TEST_AUTO")) {
        int pair[2];
        if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)) return -1;
        return udp=pair[0];
    }
    udp=dup(3);
    if (udp>=0) fcntl(udp,F_SETFL,O_NONBLOCK);
    return udp;
}
int __wrap_connect(int fd,const struct sockaddr *addr,socklen_t n) {
    (void)n;
    if ((getenv("XS_TEST_FD") || getenv("XS_CHAIN") || getenv("XS_GUEST")) && fd!=prepared) abort();
    prepared=-1;
    if (getenv("XS_CHAIN")) {
        uint16_t port=((const struct sockaddr_in *)addr)->sin_port;
        return write(fd,&port,2)==2 ? 0 : -1;
    }
    return fd==udp || fd==tcp ? 0 : -1;
}
int __wrap_bind(int fd,const struct sockaddr *addr,socklen_t n) {
    return __wrap_connect(fd,addr,n);
}
static int address(void *dst,socklen_t *len,unsigned port) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    if (!dst || *len<sizeof a) return -1;
    memcpy(dst,&a,sizeof a);
    *len=sizeof a;
    return 0;
}
int __wrap_getsockname(int fd,struct sockaddr *addr,socklen_t *len) {
    return fd==udp ? address(addr,len,12345) : -1;
}
ssize_t __wrap_sendmsg(int fd,const struct msghdr *msg,int flags) {
    (void)fd; (void)msg; (void)flags;
    errno=EINVAL; /* Запретить GSO для этой пары. */
    return -1;
}
ssize_t __wrap_sendto(int fd,const void *p,size_t n,int flags,const struct sockaddr *a,socklen_t len) {
    (void)flags; (void)a; (void)len;
    return write(fd,p,n);
}
int __wrap_sendmmsg(int fd,struct mmsghdr *msg,unsigned count,int flags) {
    (void)flags;
    for (unsigned i=0;i<count;i++) {
        struct msghdr *m=&msg[i].msg_hdr;
        ssize_t n=writev(fd,m->msg_iov,m->msg_iovlen);
        if (n<0) return i ? (int)i : -1;
        msg[i].msg_len=(unsigned)n;
    }
    return (int)count;
}
int __wrap_recvmmsg(int fd,struct mmsghdr *msg,unsigned count,int flags,struct timespec *timeout) {
    (void)flags; (void)timeout;
    for (unsigned i=0;i<count;i++) {
        struct msghdr *m=&msg[i].msg_hdr;
        ssize_t n=readv(fd,m->msg_iov,m->msg_iovlen);
        if (n<0) return i ? (int)i : -1;
        address(m->msg_name,&m->msg_namelen,12346);
        m->msg_flags=0;
#ifdef SO_RXQ_OVFL
        if (fd==udp && getenv("XS_TEST_FD")) {
            /* Повторный снимок счётчика не должен удвоить потери. */
            struct cmsghdr *c=CMSG_FIRSTHDR(m);
            if (!c || m->msg_controllen<CMSG_SPACE(sizeof(uint32_t))) abort();
            c->cmsg_level=SOL_SOCKET;
            c->cmsg_type=SO_RXQ_OVFL;
            c->cmsg_len=CMSG_LEN(sizeof(uint32_t));
            memcpy(CMSG_DATA(c),&(uint32_t){7},sizeof(uint32_t));
            m->msg_controllen=CMSG_SPACE(sizeof(uint32_t));
        } else
#endif
        m->msg_controllen=0;
        msg[i].msg_len=(unsigned)n;
    }
    return (int)count;
}
