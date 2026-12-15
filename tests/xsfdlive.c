/* Дескриптор приложения против настоящего xnode. Режимы без параметра
 * и с выходным файлом соответствуют контракту STEER_XNODE_PACKET. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "xsfd.h"
#include "xsconf.h"
#include "xschannel.h"
#include "xspath.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr,"xsfdlive: %d, %s\n",__LINE__,#x); exit(1); } } while (0)
static struct xs_fd_control *ctl;
static int tun[2],stop[2], switched, reconnected;
static _Atomic int udp,tcp,saved,ready,down;
static const char *out,*choice,*country;
static int revoked;
static unsigned char root[32];
static char profile[XS_CONF_MAX+1];
static int protect(void *arg,int fd) {
    struct sockaddr_storage ss;
    socklen_t len=sizeof ss;
    CHECK(arg==tun && getpeername(fd,(void *)&ss,&len)<0 && errno==ENOTCONN);
    int type;
    len=sizeof type;
    CHECK(!getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len));
    if (type==SOCK_DGRAM) udp++;
    else if (type==SOCK_STREAM) tcp++;
    else CHECK(0);
    return 0;
}
static void state(void *arg,int mtu) {
    CHECK(arg==tun);
    if (!mtu) down++;
    else CHECK(!revoked);
}
static int save(void *arg,const char *p,size_t n) {
    struct xs_conf c;
    struct xs_secrets k;
    char err[256];
    CHECK(arg==tun && !xs_conf_parse(p,n,XS_ROLE_SPOKE,&c,&k,err,sizeof err));
    xs_conf_wipe(&k);
    if (choice && strcmp(c.trust.expected,choice)) return 0;
    if (!choice && !memcmp(c.trust.root,root,32)) return 0;
    if (!saved) {
        int fd=open(out,O_WRONLY|O_EXCL|O_CREAT,0600);
        CHECK(fd>=0 && write(fd,p,n)==(ssize_t)n && !close(fd));
        saved=1;
    }
    return 0;
}
static void stats(void *arg,const struct xs_fd_stats *s) {
    CHECK(arg==tun);
    if (!s->up || !s->mtu) return;
    CHECK(s->quic && s->datagram && s->certificate_until);
    if (!out) { ready=1; return; }
    if (choice && !switched) {
        CHECK(xs_fd_select(ctl,"no.such.xst")<0 && !xs_fd_select(ctl,*country ? country : choice));
        switched=1;
        return;
    }
    if (!saved || (choice && strcmp(choice,s->node))) return;
    if (!reconnected) {
        reconnected=down+1;
        CHECK(!xs_fd_network_changed(ctl));
        return;
    }
    if (down>=reconnected && !ready) {
        ready=1;
        CHECK(write(stop[1],"s",1)==1);
    }
}
static void *exchange(void *arg) {
    (void)arg;
    uint8_t ip[]={0x45,0,0,28,0,0,0,0,64,17,0x66,0x33,10,77,0,3,10,77,0,2,4,0,4,1,0,8,0,0};
    if (revoked) {
        sleep(5);
        CHECK(write(stop[1],"s",1)==1);
        return NULL;
    }
    while (!ready) usleep(10000);
    CHECK(write(tun[1],ip,sizeof ip)==sizeof ip);
    ip[8]=63; ip[10]=0x67; ip[15]=2; ip[19]=3;
    uint8_t pkt[100];
    struct pollfd f={tun[1],POLLIN,0};
    CHECK(poll(&f,1,4000)>0 && read(tun[1],pkt,sizeof pkt)==sizeof ip && !memcmp(pkt,ip,sizeof ip));
    CHECK(write(stop[1],"s",1)==1);
    return NULL;
}
int main(int argc,char **argv) {
    alarm(25);
    struct xs_fd_options o={.protect=protect,.arg=tun,.state=state};
    if (argc==3 && !strcmp(argv[1],"import")) {
        char link[4096];
        CHECK(fgets(link,sizeof link,stdin));
        link[strcspn(link,"\r\n")]=0;
        CHECK(!xs_fd_bootstrap(&o,link,NULL,argv[2]) && tcp>=2);
        return 0;
    }
    if (argc==3 && !strcmp(argv[1],"revoked")) { revoked=1; argv++; argc--; }
    CHECK(argc==2 || argc==3 || argc==5);
    if (argc>2) out=argv[2];
    if (argc>3) { choice=argv[3]; country=argv[4]; }
    FILE *f=fopen(argv[1],"r");
    CHECK(f);
    size_t n=fread(profile,1,sizeof profile,f);
    CHECK(n && feof(f) && !fclose(f));
    struct xs_conf c;
    struct xs_secrets k;
    char err[256];
    CHECK(!xs_conf_parse(profile,n,XS_ROLE_SPOKE,&c,&k,err,sizeof err));
    memcpy(root,c.trust.root,32);
    xs_conf_wipe(&k);
    if (choice) {
        uint32_t rate,rtt;
        CHECK(!xs_fd_probe(&o,profile,n,choice,&rate,&rtt) && rate && rtt && udp);
    }
    CHECK(!socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK,0,tun) && !pipe(stop));
    o.tun=tun[0]; o.stop=stop[0];
    struct xs_fd_events e={.stats=stats,.profile=out ? save : NULL};
    ctl=xs_fd_new();
    CHECK(ctl);
    pthread_t th;
    if (!out) CHECK(!xs_thread(&th,exchange,NULL));
    int rc=xs_run_fd_ex(&o,profile,n,ctl,&e);
    CHECK(!rc || (revoked && rc==3));
    if (!out) CHECK(!pthread_join(th,NULL));
    if (revoked) CHECK(!ready && udp && tcp);
    else CHECK(ready && udp && down && (!out || saved));
    CHECK(xs_fd_refresh(ctl)<0 && fcntl(o.tun,F_GETFD)>=0 && fcntl(o.stop,F_GETFD)>=0);
    xs_fd_free(ctl);
    return 0;
}
