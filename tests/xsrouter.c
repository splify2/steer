/* Граница ОС стенда xsrouter.go. Демон и программы плагина скомпонованы
 * из своих штатных объектов. Все соединения — унаследованные socketpair. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "tun.h"
#include "plugkit.h"
#include "xsmesh.h"

/* Вместо listen на файловом сокете Go передаёт уже соединённый конец
 * клиентской пары на fd 3. Дальше работает штатный цикл epoll. */
int __wrap_bind(int fd,const struct sockaddr *a,socklen_t n) {
    (void)n;
    if (a->sa_family!=AF_UNIX) { errno=EAFNOSUPPORT; return -1; }
    return dup3(3,fd,O_CLOEXEC)<0 ? -1 : 0;
}
int __wrap_listen(int fd,int n) { (void)fd; (void)n; return 0; }
static int denied;
int __wrap_accept4(int fd,struct sockaddr *a,socklen_t *len,int flags) {
    (void)a; (void)len; (void)flags;
    char byte;
    struct iovec iov={&byte,1};
    union { struct cmsghdr align; char data[CMSG_SPACE(sizeof(int))]; } buf;
    struct msghdr m={.msg_iov=&iov,.msg_iovlen=1,.msg_control=buf.data,.msg_controllen=sizeof buf.data};
    if (recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC)!=1) return -1;
    denied=!byte;
    struct cmsghdr *ch=CMSG_FIRSTHDR(&m);
    int c;
    if (!ch || ch->cmsg_type!=SCM_RIGHTS || ch->cmsg_len!=CMSG_LEN(sizeof c)) abort();
    memcpy(&c,CMSG_DATA(ch),sizeof c);
    if (fcntl(c,F_SETFL,O_NONBLOCK)) abort();
    return c;
}
struct output;
int __wrap_bind_device(struct output *o,const char *dev) { (void)o; (void)dev; return 0; }
int __wrap_dnsd_main(int argc,char **argv,int (*retire)(pid_t)) {
    (void)argc; (void)argv; (void)retire;
    char buf[4096];
    while (read(3,buf,sizeof buf)>0) {}
    return 0;
}
struct loop_timer;
void __real_loop_timer_set(struct loop_timer *,long);
void __wrap_loop_timer_set(struct loop_timer *t,long ms) {
    __real_loop_timer_set(t,ms==15000 ? 1500 : ms);
}

int __wrap_s2p_tun_open(struct tun_dev *tun,int want,const char *dev) {
    (void)dev;
    /* Старый помощник с hello и up, без поддержки XSP1. */
    if (!strcmp(pk_out()->tun.name,"old")) {
        static const char up[]="{\"ev\":\"up\"}\n";
        if (write(3,up,sizeof up-1)!=sizeof up-1) abort();
        for (;;) pause();
    }
    int pair[2];
    if (want!=1 || socketpair(AF_UNIX,SOCK_DGRAM,0,pair)) abort();
    *tun=(struct tun_dev){.fd=pair[0]};
    return 1;
}
int __wrap_s2p_run_quiet(const char *const *argv) { (void)argv; return 0; }
/* Обновления xlink проверяет соседний fdChain. Здесь учитываем только xtun. */
int __wrap_xp_dial(const struct xp_dial *d,const struct xp_path *p) { (void)d; (void)p; return -1; }

static int dial;
int __wrap_socket(int family,int type,int proto) {
    if (family!=AF_INET || !(type&SOCK_STREAM) || proto) abort();
    if (!strcmp(pk_out()->tun.name,"backup")) {
        if (dial++) abort();
        return dup(19);
    }
    if (++dial>15) abort();
    return dup(3+dial);
}
int __wrap_connect(int fd,const struct sockaddr *addr,socklen_t n) {
    (void)n;
    /* После обрыва недоступны и прямой путь, и реле к прежнему выходу. */
    if (dial==6 || dial==13 || dial==14 || !strcmp(pk_out()->tun.name,"offline")) { errno=ECONNREFUSED; return -1; }
    uint32_t header[]={htonl(getpid()),htonl(ntohs(((const struct sockaddr_in *)addr)->sin_port))};
    return write(fd,header,sizeof header)==sizeof header ? 0 : -1;
}

/* В изолированной сборке getsockopt недоступен даже для socketpair. */
int __wrap_getsockopt(int fd,int level,int key,void *v,socklen_t *len) {
    (void)fd;
    if (level!=SOL_SOCKET) return -1;
    if (key==SO_PEERCRED && *len==sizeof(struct ucred)) {
        uid_t uid=getuid();
        if (denied) uid=uid==60000 ? 60001 : 60000;
        *(struct ucred *)v=(struct ucred){.uid=uid,.pid=getppid()};
        return 0;
    }
    if ((key==SO_ERROR || key==SO_TYPE) && *len==sizeof(int)) {
        *(int *)v=key==SO_TYPE ? SOCK_SEQPACKET : 0;
        return 0;
    }
    return -1;
}

/* Как в xsmemory-io, включая вызовы из разделяемой net1. Дескрипторы
 * уже неблокирующие, SIGPIPE выключен демоном и плагином. */
ssize_t send(int fd,const void *buf,size_t n,int flags) {
    (void)flags;
    return write(fd,buf,n);
}
