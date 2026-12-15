/* Пакетный вход. Маршруты, адрес TUN и DNS задаёт владелец fd.
 * Сокеты без connect принимают смену адреса и порта пира. Вызов
 * protect обязателен для каждого нового сокета, в том числе после
 * смены сети. Имена разрешает системный getaddrinfo рабочего потока. */
#define _GNU_SOURCE
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <unistd.h>
#include "awgwire.h"
#include "monotime.h"

struct channel {
    const struct awg_fd_options *o;
    int udp[2], error;
    uint8_t input[65536];
};
static int open_udp(const struct awg_fd_options *o, int family, uint16_t port) {
    int fd=socket(family,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,IPPROTO_UDP);
    if (fd<0) return -1;
    if (o->protect && o->protect(o->arg,fd)) { close(fd); return -2; }
    if (family==AF_INET6) {
        struct sockaddr_in6 addr={.sin6_family=AF_INET6,.sin6_port=htons(port)};
        int one=1;
        if (setsockopt(fd,IPPROTO_IPV6,IPV6_V6ONLY,&one,sizeof one) ||
            bind(fd,(struct sockaddr *)&addr,sizeof addr)) goto fail;
    } else {
        struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(port)};
        if (bind(fd,(struct sockaddr *)&addr,sizeof addr)) goto fail;
    }
    return fd;
fail:
    close(fd);
    return -1;
}
static void disconnect_udp(struct channel *ch) {
    for (int j=0;j<2;j++) {
        if (ch->udp[j]>=0) close(ch->udp[j]);
        ch->udp[j]=-1;
    }
}
static int setup(struct channel *ch, struct awg_conf *c) {
    disconnect_udp(ch);
    ch->udp[0]=open_udp(ch->o,AF_INET,c->listen_port);
    if (ch->udp[0]==-2) return -1;
    if (!ch->o->v4only) ch->udp[1]=open_udp(ch->o,AF_INET6,c->listen_port);
    if (ch->udp[1]==-2 || (ch->udp[0]<0 && ch->udp[1]<0)) return -1;
    for (size_t i=0;i<c->peer_n;i++) {
        struct awg_peer *pe=&c->peer[i];
        if (!pe->has_ep) continue;
        struct addrinfo hints={.ai_family=ch->udp[1]<0?AF_INET:ch->udp[0]<0?AF_INET6:AF_UNSPEC,
                               .ai_socktype=SOCK_DGRAM,.ai_flags=AI_NUMERICSERV};
        struct addrinfo *res=NULL;
        char port[8];
        snprintf(port,sizeof port,"%u",pe->ep_port);
        if (getaddrinfo(pe->ep_host,port,&hints,&res)) return -1;
        if (!res || res->ai_addrlen>sizeof pe->ep) { if (res) freeaddrinfo(res); return -1; }
        memcpy(&pe->ep,res->ai_addr,res->ai_addrlen);
        pe->ep_len=res->ai_addrlen;
        freeaddrinfo(res);
    }
    return 0;
}
static void emit_udp(void *arg, const struct sockaddr_storage *addr, socklen_t sl, const uint8_t *m, size_t n) {
    struct channel *ch=arg;
    int fd=ch->udp[addr->ss_family==AF_INET6];
    /* Потерю UDP отработает повтор рукопожатия. Очереди поверх UDP нет. */
    if (fd>=0) sendto(fd,m,n,MSG_NOSIGNAL,(const struct sockaddr *)addr,sl);
}
static void deliver(void *arg, const uint8_t *ip, size_t n) {
    struct channel *ch=arg;
    ssize_t r=write(ch->o->tun,ip,n);
    if (r<0 && errno!=EAGAIN && errno!=EINTR && errno!=ENOBUFS) ch->error=1;
}
static void changed(void *arg, int mtu) {
    const struct awg_fd_options *o=((struct channel *)arg)->o;
    if (o->state) o->state(o->arg,mtu);
}
int aw_loop(const struct awg_fd_options *o, struct awg_conf *c, const struct awg_secrets *s) {
    struct aw_ctx *d=calloc(1,sizeof *d);
    struct channel *ch=calloc(1,sizeof *ch);
    if (!d || !ch) { free(d); free(ch); return 1; }
    ch->o=o; ch->udp[0]=ch->udp[1]=-1;
    d->arg=ch; d->send=emit_udp; d->deliver=deliver; d->state=changed;
    int rc=1;
    if (setup(ch,c)) goto done;
    d->now=steer_boot_ms();
    if (aw_start(d,c,s)) { rc=2; goto done; }
    while (!ch->error && !d->failed) {
        struct pollfd f[]={{o->tun,POLLIN,0},{o->stop,POLLIN,0},{o->network>0?o->network:-1,POLLIN,0},
                           {ch->udp[0],POLLIN,0},{ch->udp[1],POLLIN,0}};
        d->now=steer_boot_ms();
        int delay=aw_tick(d);
        if (d->failed) break;
        /* У помощника после on_fail маршрут может уже не вести в TUN.
         * Когда больше нет повторов и keepalive, супервизор заново
         * разрешит имя и откроет устройство. VpnService владеет fd сам. */
        if (o->stop<0 && !d->up && delay<0) break;
        int r=poll(f,5,delay);
        if (r<0 && errno==EINTR) continue;
        if (r<0) break;
        if (f[1].revents) { rc=0; break; }
        d->now=steer_boot_ms();
        if (f[2].revents) {
            uint8_t b[64];
            if (read(f[2].fd,b,sizeof b)<=0 || setup(ch,c)) break;
            d->now=steer_boot_ms();
            aw_rebind(d);
            continue;
        }
        if (f[0].revents&(POLLHUP|POLLERR|POLLNVAL)) break;
        if (f[0].revents&POLLIN) {
            ssize_t n=read(o->tun,ch->input,sizeof ch->input);
            if (n>0) aw_out(d,ch->input,n);
            else if (!n || (errno!=EAGAIN && errno!=EINTR)) break;
        }
        for (int j=3;j<5;j++) if (f[j].revents) {
            struct sockaddr_storage ep={0};
            socklen_t sl=sizeof ep;
            ssize_t n=recvfrom(f[j].fd,ch->input,sizeof ch->input,0,(struct sockaddr *)&ep,&sl);
            if (n>0) aw_in(d,ch->input,n,&ep,sl);
            if (f[j].revents&(POLLNVAL|POLLHUP)) ch->error=1;
        }
    }
done:
    disconnect_udp(ch);
    aw_close(d); free(d);
    steer_wipe(ch,sizeof *ch); free(ch);
    return rc;
}
int awg_run_fd(const struct awg_fd_options *o, const char *profile, size_t n) {
    if (!o || o->tun<0 || !profile || n>256*1024) return 2;
    struct awg_conf *c=calloc(1,sizeof *c);
    struct awg_secrets s;
    char err[160];
    if (!c) return 1;
    int rc=2;
    if (!awg_conf_parse(profile,n,c,&s,err,sizeof err) && !aw_validate(c,&s,err,sizeof err))
        rc=aw_loop(o,c,&s);
    awg_conf_free(c); awg_secrets_wipe(&s); free(c);
    return rc;
}
