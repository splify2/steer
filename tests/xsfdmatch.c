/* Сетевую пару и TUN заменяют два socketpair. Профили подписывает Go.
 * Настоящие цикл клиента, Upgrade, ключи, MTU и пакет в обе стороны.
 * Нет VpnService, сети и системных вызовов настройки интерфейса. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <errno.h>
#include <stdatomic.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <time.h>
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
    if (type&SOCK_NONBLOCK) CHECK(!fcntl(net[0],F_SETFL,O_NONBLOCK));
    return dup(net[0]);
}
int __wrap_connect(int fd, const struct sockaddr *a, socklen_t n) {
    CHECK(fd>=0 && fd==protected && a->sa_family==AF_INET && n);
    return 0;
}
int __wrap_getsockopt(int fd, int level, int name, void *val, socklen_t *lenp) {
    if (fd==tun[0] && level==SOL_SOCKET && name==SO_TYPE) {
        *(int *)val=SOCK_DGRAM;
        return 0;
    }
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
/* Две первые попытки записи в TUN прерываются. После POLLOUT
 * должен прийти тот же целый IP и ровно один раз. */
static atomic_int attempts;
ssize_t __real_write(int,const void *,size_t);
ssize_t __wrap_write(int fd,const void *p,size_t n) {
    if (fd==tun[0] && fd>0) {
        int i=attempts++;
        if (i<2) { errno=i ? EAGAIN : EINTR; return -1; }
    }
    return __real_write(fd,p,n);
}
static int eof_log,eof_stats;
static void log_line(void *arg,const char *line) {
    CHECK(arg==tun);
    if (strstr(line,"поток закрылся")) {
        eof_log++;
        CHECK(write(stop[1],"x",1)==1);
    }
}
static void observe(void *arg,const struct xs_fd_stats *s) {
    CHECK(arg==tun);
    if (s->resets) {
        CHECK(s->resets==1 && s->last_down_code==XS_DOWN_EOF && s->last_down_conn==0);
        CHECK(strstr(s->last_down,"поток закрылся") && !s->up && !s->dropped);
        eof_stats=1;
    }
}
static void *client(void *unused) {
    (void)unused;
    struct xs_fd_options o={tun[0],stop[0],protect,tun,state};
    struct xs_fd_events e={.stats=observe,.log=log_line};
    CHECK(xs_run_fd_ex(&o,profile,len,NULL,&e)==0);
    return NULL;
}
/* Переводим часы ровно между выводом гибридных ключей и проверкой
 * подтверждения на одной из сторон. Другой поток идёт в реальном времени. */
static _Thread_local int expire;
time_t __real_time(time_t *);
time_t __wrap_time(time_t *p) {
    if (expire!=2) return __real_time(p);
    if (p) *p=INT32_MAX;
    return INT32_MAX;
}
int __real_xs_hs_hybrid(struct xs_hs *,const uint8_t *,const uint8_t *,
                        struct tls13_keys *,struct tls13_keys *);
int __wrap_xs_hs_hybrid(struct xs_hs *hs,const uint8_t *ss,const uint8_t *digest,
                        struct tls13_keys *tx,struct tls13_keys *rx) {
    int rc=__real_xs_hs_hybrid(hs,ss,digest,tx,rx);
    if (!rc && expire) expire=2;
    return rc;
}
struct endtest { int fd, client_expires; const char *path; };
static void *expire_client(void *arg) {
    struct endtest *a=arg;
    struct xs_conf *c=malloc(sizeof *c);
    struct xs_secrets sec;
    struct xs_session s;
    char err[256];
    CHECK(c && !xs_conf_load(a->path,XS_ROLE_SPOKE,c,&sec,err,sizeof err));
    expire=a->client_expires;
    CHECK(xs_session_start(&s,a->fd,c,&sec,0,XS_TUN,0)<0);
    CHECK(!expire || expire==2);
    close(a->fd);
    xs_conf_wipe(&sec);
    free(c);
    return NULL;
}
static void expiry(const char *path,const struct xs_conf *c,const struct xs_secrets *sec) {
    for (int i=0;i<2;i++) {
        int fds[2];
        pthread_t th;
        struct xs_session s;
        CHECK(!socketpair(AF_UNIX,SOCK_STREAM,0,fds));
        struct endtest a={fds[0],i,path};
        CHECK(!pthread_create(&th,NULL,expire_client,&a));
        expire=!i;
        int rc=xs_session_start(&s,fds[1],c,sec,1,XS_TUN,0);
        if (i) { CHECK(!rc); xs_session_stop(&s); }
        else CHECK(rc<0 && expire==2);
        expire=0;
        close(fds[1]);
        CHECK(!pthread_join(th,NULL));
    }
}
static void datagram(void) {
    struct xs_payload peer={.ver=1,.flags=0xb8,.mtu=1200};
    uint8_t marker[]="XLD1";
    CHECK(xs_xloss_agreed(1,&peer,marker) && !xs_xloss_agreed(0,&peer,marker));
    peer.flags|=XS_FLAG_PATH;
    CHECK(xs_xloss_agreed(1,&peer,marker));
    for (unsigned i=0;i<4;i++) {
        marker[i]^=1;
        CHECK(!xs_xloss_agreed(1,&peer,marker));
        marker[i]^=1;
    }
    for (unsigned bit=16;bit<=128;bit*=2) {
        peer.flags^=bit;
        CHECK(xs_xloss_agreed(1,&peer,marker)==(bit==XS_FLAG_PATH));
        peer.flags^=bit;
    }
    peer.mtu=1201;
    CHECK(!xs_xloss_agreed(1,&peer,marker));
    peer.mtu=0;
    CHECK(!xs_xloss_agreed(1,&peer,marker));
    uint8_t key[32]={3}, first[33]={0}, copy[33], packet[33]={0};
    struct xs_datagrams d;
    CHECK(!xs_tun_datagrams(&d,key,key,TLS13_AEAD_AES128,UINT64_MAX));
    first[16]=42;
    CHECK(!xs_datagram_seal(&d,first,1));
    memcpy(copy,first,sizeof first);
    copy[0]=1;
    CHECK(xs_datagram_open(&d,copy,sizeof copy)==XS_DG_AUTH && !d.top);
    memcpy(copy,first,sizeof first);
    CHECK(!xs_datagram_open(&d,copy,sizeof copy) && copy[16]==42);
    CHECK(xs_datagram_open(&d,first,sizeof first)==XS_DG_DUPLICATE);
    CHECK(!xs_datagram_seal(&d,first,1));
    d.seq=XS_DG_WINDOW;
    CHECK(!xs_datagram_seal(&d,packet,1) && !xs_datagram_open(&d,packet,sizeof packet));
    memcpy(copy,first,sizeof first);
    CHECK(!xs_datagram_open(&d,copy,sizeof copy)); /* top-8191 */
    CHECK(xs_datagram_open(&d,first,sizeof first)==XS_DG_DUPLICATE);
    CHECK(!xs_datagram_seal(&d,packet,1) && !xs_datagram_open(&d,packet,sizeof packet));
    CHECK(xs_datagram_open(&d,first,sizeof first)==XS_DG_LATE);
    d.seq=UINT64_MAX-1;
    CHECK(!xs_datagram_seal(&d,packet,1) && xs_datagram_seal(&d,packet,1)<0);
    memcpy(copy,packet,sizeof copy);
    CHECK(!xs_datagram_open(&d,copy,sizeof copy) && d.top==UINT64_MAX);
    d.until=0;
    CHECK(xs_datagram_open(&d,packet,sizeof packet)==XS_DG_EXPIRED);
    xs_datagrams_stop(&d);

    uint8_t wide[1250]={0}, reply[11], probe[1209];
    CHECK(!xs_tun_datagrams(&d,key,key,TLS13_AEAD_AES128,UINT64_MAX));
    CHECK(xs_datagram_seal(&d,wide,1101)==XS_DG_INVALID);
    d.wide=1;
    CHECK(xs_datagram_seal(&d,wide,1219)==XS_DG_INVALID);
    CHECK(!xs_datagram_seal(&d,wide,1218) && !xs_datagram_open(&d,wide,sizeof wide));
    xs_probe_make(&d,probe,0);
    CHECK(!memcmp(probe,(uint8_t[1209]){9,[8]=1},sizeof probe));
    CHECK(xs_probe_control(&d,probe,sizeof probe,0,reply)==2);
    CHECK(!memcmp(reply,(uint8_t[11]){10,[8]=1},11));
    for (unsigned i=2;i<=401;i++) {
        if (i>=12 && i<=14) { d.seq++; continue; }
        uint8_t data[33]={0};
        CHECK(!xs_datagram_seal(&d,data,1) && !xs_datagram_open(&d,data,sizeof data));
        if (i<401) CHECK(!xs_probe_control(&d,data+16,1,400,reply));
    }
    CHECK(xs_probe_control(&d,probe,sizeof probe,500,reply)==2 && reply[10]==11);
    for (int i=1;i<=4;i++) {
        CHECK(!d.path.blocked);
        xs_probe_make(&d,probe,i*500);
    }
    CHECK(d.path.blocked && xs_probe_control(&d,reply,11,2010,probe)==1 && d.path.blocked);
    reply[8]=2;
    CHECK(xs_probe_control(&d,reply,11,2020,probe)==1 && !d.path.blocked && d.path.measured==11);
    d.path.blocked=1;
    CHECK(xs_probe_control(&d,reply,11,2030,probe)==1 && d.path.blocked);
    reply[8]=5;
    reply[9]=4;
    CHECK(xs_probe_control(&d,reply,11,2040,probe)==1 && d.path.blocked);
    CHECK(xs_probe_control(&d,probe,sizeof probe,3500,reply)==2 && reply[10]==11);
    CHECK(xs_probe_control(&d,probe,sizeof probe,3501,reply)==2 && !reply[10] && !reply[9]);
    d.service=5;
    CHECK(xs_datagram_seal(&d,wide,1101)==XS_DG_INVALID);
    xs_datagrams_stop(&d);
}
static void update(char **argv) {
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    CHECK(!xs_conf_load(argv[1],XS_ROLE_SPOKE,&c,&sec,err,sizeof err));
    struct xs_deny deny={.lock=PTHREAD_MUTEX_INITIALIZER};
    c.trust.network=&deny;
    FILE *f=fopen(argv[4],"rb");
    CHECK(f);
    size_t stale=fread(profile,1,sizeof profile,f);
    CHECK(stale>64 && feof(f) && !fclose(f));
    uint64_t revision=0;
    uint8_t issuer[32]={0};
    struct xs_conf saved=c;
    CHECK(xs_apply_update(&c,&sec,issuer,(uint8_t *)profile,stale,&revision)==-1);
    CHECK(!revision && !deny.count && !memcmp(&saved,&c,sizeof c));
    f=fopen(argv[2],"rb");
    CHECK(f);
    size_t n=fread(profile,1,sizeof profile,f);
    CHECK(n>64 && feof(f) && !fclose(f));
    uint8_t *p=(uint8_t *)profile;
    revision=124;
    CHECK(xs_apply_update(&c,&sec,issuer,p,n,&revision)<0 && !memcmp(&saved,&c,sizeof c));
    revision=0;
    p[n-1]^=1;
    CHECK(xs_apply_update(&c,&sec,issuer,p,n,&revision)<0 && !memcmp(&saved,&c,sizeof c));
    p[n-1]^=1;
    /* Старый список запрещает CA отзыва. Успешная подпись XSR2
     * при этом не должна снимать запрет с собственного издателя. */
    uint8_t blocked[40];
    size_t crl=n-64-257*40;
    CHECK(crl<n && crl>=132 && !memcmp(p+crl-132,"XSC3",4));
    memcpy(blocked,p+crl-132+32,32);
    memset(blocked+32,255,8);
    CHECK(!xs_publish_crl(&c.trust,blocked,1));
    CHECK(xs_apply_update(&c,&sec,issuer,p,n,&revision)==-1 && !revision && deny.count==1);
    CHECK(!xs_publish_crl(&c.trust,NULL,0));
    CHECK(!xs_apply_update(&c,&sec,issuer,p,n,&revision) && revision==123);
    CHECK(!xs_apply_update(&c,&sec,issuer,p,n,&revision));
    p[6+4]=4;
    CHECK(xs_apply_update(&c,&sec,issuer,p,n,&revision)==-1);
    p[6+4]=5;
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
    if (argc==5) { update(argv); return 0; }
    uint8_t report[XP_SIZE+9]={0};
    struct xp_report r;
    for (size_t n=XP_SIZE-1;n<=sizeof report;n++)
        CHECK((!xp_decode_report(&r,report,n))==(n==XP_SIZE || n==XP_SIZE+8));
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
    expiry(argv[1],&c,&sec);
    datagram();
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
    CHECK(!close(net[1]) && !pthread_join(th,NULL));
    CHECK(eof_log==1 && eof_stats && attempts==3);
    CHECK(protected>=0 && up==s.mtu && down==1 && fcntl(tun[0],F_GETFD)>=0 && fcntl(stop[0],F_GETFD)>=0);
    xs_session_stop(&s);
    xs_conf_wipe(&sec);
    puts("xs_run_fd, защита сокета, MTU, IPv4 в обе стороны, EOF и журнал прошли");
    return 0;
}
