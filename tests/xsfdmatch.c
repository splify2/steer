/* Сетевую пару и TUN заменяют два socketpair. Профили подписывает Go.
 * Настоящие цикл клиента, Upgrade, ключи, MTU и пакет в обе стороны.
 * Нет VpnService, сети и системных вызовов настройки интерфейса. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "xschannel.h"
#include "xsfd.h"
#include "xsservice.h"
#include "xspath.h"
#include "xswire.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"xsfdmatch, отказ в строке %d\n",__LINE__); exit(1); } } while (0)
static int net[2], tun[2], stop[2], protected=-1, up, down;
static char profile[XS_CONF_MAX+1];
static size_t len;

int __wrap_socket(int family, int type, int proto) {
    CHECK(family==AF_INET && (type&SOCK_STREAM) && !proto);
    return dup(net[0]);
}
int __wrap_connect(int fd, const struct sockaddr *a, socklen_t n) {
    CHECK(fd>=0 && fd==protected && a->sa_family==AF_INET && n);
    return 0;
}
int __wrap_getsockopt(int fd, int level, int name, void *val, socklen_t *lenp) {
    CHECK(fd==protected && level==SOL_SOCKET && name==SO_ERROR && *lenp==sizeof(int));
    *(int *)val=0;
    return 0;
}
static int protect(void *arg, int fd) {
    CHECK(arg==tun && protected<0);
    protected=fd;
    return 0;
}
static int refused;
static int deny(void *arg,int fd) {
    CHECK(arg==tun && fd>=0);
    refused++;
    return -1;
}
static void state(void *arg, int mtu) {
    CHECK(arg==tun);
    if (mtu) up=mtu;
    else down++;
}
static void *client(void *unused) {
    (void)unused;
    struct xs_fd_options o={tun[0],stop[0],protect,tun,state};
    CHECK(xs_run_fd(&o,profile,len)==0);
    return NULL;
}
static void update(char **argv) {
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    CHECK(!xs_conf_load(argv[1],XS_ROLE_SPOKE,&c,&sec,err,sizeof err));
    struct xs_deny deny={.lock=PTHREAD_MUTEX_INITIALIZER};
    c.trust.network=&deny;
    FILE *f=fopen(argv[2],"rb");
    CHECK(f);
    size_t n=fread(profile,1,sizeof profile,f);
    CHECK(n>64 && feof(f) && !fclose(f));
    uint8_t *p=(uint8_t *)profile;
    uint64_t revision=124;
    uint8_t issuer[32]={0};
    struct xs_conf saved=c;
    CHECK(xs_apply_update(&c,&sec,issuer,p,n,&revision)<0 && !memcmp(&saved,&c,sizeof c));
    revision=0;
    p[n-1]^=1;
    CHECK(xs_apply_update(&c,&sec,issuer,p,n,&revision)<0 && !memcmp(&saved,&c,sizeof c));
    p[n-1]^=1;
    CHECK(!xs_apply_update(&c,&sec,issuer,p,n,&revision) && revision==123);
    CHECK(memcmp(c.trust.root,saved.trust.root,32) && !memcmp(c.trust.previous,saved.trust.root,32));
    CHECK(!strcmp(c.peer->endpoint,"127.0.0.2") && deny.count==257 && xs_select_node(&c,"FR"));
    f=fopen(argv[3],"rb");
    CHECK(f);
    struct xp_assembly a={0};
    const uint8_t *directory=NULL;
    int high;
    while ((high=fgetc(f))!=EOF) {
        int low=fgetc(f);
        CHECK(low>=0 && !directory);
        n=(size_t)high*256+low;
        CHECK(n && fread(p,1,n,f)==n);
        directory=xp_fragment(&a,p,&n);
    }
    CHECK(!fclose(f) && directory && n==c.nodes_n && !memcmp(c.nodes,directory,n));
    free(deny.entries);
    pthread_mutex_destroy(&deny.lock);
    xs_conf_wipe(&sec);
    puts("XSU2, переход корня, смена адреса, отзывы, откат и сборка каталога прошли");
}
int main(int argc, char **argv) {
    if (argc==4) { update(argv); return 0; }
    alarm(12);
    CHECK(argc==3);
    FILE *f=fopen(argv[1],"r");
    CHECK(f);
    len=fread(profile,1,sizeof profile,f);
    CHECK(len && feof(f) && !fclose(f));
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    CHECK(!xs_conf_load(argv[2],XS_ROLE_HUB,&c,&sec,err,sizeof err));
    CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,net) && !socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,tun) && !pipe(stop));
    struct xs_fd_options o={tun[0],stop[0],deny,tun,state};
    uint32_t rate,rtt;
    CHECK(xs_fd_probe(&o,profile,len,NULL,&rate,&rtt)<0 && refused && protected<0);
    pthread_t th;
    CHECK(!xs_thread(&th,client,NULL));
    struct xs_session s;
    CHECK(!xs_session_start(&s,net[1],&c,&sec,1,XS_TUN,0));
    uint8_t ip[]={0x45,0,0,28,0,0,0,0,64,17,0x66,0x35,10,77,0,1,10,77,0,2,4,0,4,1,0,8,0,0};
    CHECK(write(tun[1],ip,sizeof ip)==sizeof ip);
    for (;;) {
        uint8_t op,*p;
        size_t n;
        uint32_t id;
        int rc=xs_session_recv(&s,&op,&id,&p,&n);
        CHECK(rc>=0);
        if (!rc) {
            struct pollfd wait={net[1],POLLIN,0};
            CHECK(poll(&wait,1,2000)>0);
            continue;
        }
        CHECK(op==1 && !id && n);
        if (*p==XS_CTL_MTU) continue;
        CHECK(n==sizeof ip && !memcmp(p,ip,n));
        break;
    }
    ip[15]=2; ip[19]=1;
    CHECK(!xs_session_send(&s,1,0,ip,sizeof ip));
    struct pollfd ready={tun[1],POLLIN,0};
    uint8_t buf[100];
    CHECK(poll(&ready,1,2000)>0 && read(tun[1],buf,sizeof buf)==sizeof ip && !memcmp(buf,ip,sizeof ip));
    CHECK(write(stop[1],"x",1)==1 && !pthread_join(th,NULL));
    CHECK(protected>=0 && up==s.mtu && down==1 && fcntl(tun[0],F_GETFD)>=0 && fcntl(stop[0],F_GETFD)>=0);
    xs_session_stop(&s);
    xs_conf_wipe(&sec);
    puts("xs_run_fd, защита сокета, MTU, IPv4 в обе стороны и остановка прошли");
    return 0;
}
