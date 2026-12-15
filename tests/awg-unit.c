/* Векторы BLAKE2s (RFC 7693 и hashlib), CPS, инициатор и ответчик
 * с часами стенда. UDP и TUN — функции, сеть и права не нужны. */
#include <assert.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <ctype.h>
#include "awgwire.h"

static void vector(const uint8_t *p,const char *hex) {
    for (;*hex;hex+=2) {
        unsigned b;
        assert(sscanf(hex,"%2x",&b)==1 && *p++==b);
    }
}
static void vectors(void) {
    uint8_t b[256], key[32];
    for (int i=0;i<32;i++) key[i]=i;
    aw_blake(b,32,NULL,0,"abc",3);
    vector(b,"508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");
    aw_blake(b,16,key,32,"abc",3);
    vector(b,"61ba5f165c194692e09d12520cc4c74a");
    size_t n;
    assert(!aw_cps("<b 0xaAFF01><d><ds><dz 2><rd 8><rc 7><t><r 3>",b,&n) && n==27);
    vector(b,"aaff010000");
    for (int i=5;i<13;i++) assert(isdigit(b[i]));
    for (int i=13;i<20;i++) assert(isalpha(b[i]));
    assert(aw_cps("<r 65500><dz 10>",NULL,&n)<0);
    assert(aw_cps("<b 0xaaa>",NULL,&n)<0);
    assert(aw_cps("<unknown>",NULL,&n)<0);
}
struct end {
    struct aw_ctx ctx;
    struct awg_conf c;
    struct awg_secrets sec;
    uint8_t frame[2048];
    size_t size;
    unsigned sent, received, up, down;
};
static void send_frame(void *arg, const struct sockaddr_storage *addr, socklen_t sl, const uint8_t *m,size_t n) {
    struct end *a=arg;
    assert(addr && sl && n<=sizeof a->frame);
    memcpy(a->frame,m,n); a->size=n; a->sent++;
}
static void deliver(void *arg, const uint8_t *ip,size_t n) {
    struct end *a=arg;
    assert(n==20 && ip[0]==0x45 && ip[12]==10);
    a->received++;
}
static void state(void *arg, int mtu) {
    struct end *a=arg;
    if (mtu) { assert(mtu==1420); a->up++; }
    else a->down++;
}
static void start(struct end *a, struct end *b) {
    a->ctx=(struct aw_ctx){.now=1000,.send=send_frame,.deliver=deliver,.arg=a,.state=state};
    a->c.peer_n=1;
    struct awg_peer *p=&a->c.peer[0];
    assert(!sc_x25519_base(p->pub,b->sec.priv));
    p->ep_len=sizeof(struct sockaddr_in);
    p->ep.ss_family=AF_INET;
    a->c.aips_n=p->aip_n=1;
    a->c.aips[0]=(struct awg_prefix){AF_INET,8,{10}};
    assert(!aw_start(&a->ctx,&a->c,&a->sec) && a->up==1);
}
static void pass(struct end *a,struct end *b,int port,int corrupt) {
    struct sockaddr_storage ep={0};
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(port)};
    memcpy(&ep,&addr,sizeof addr);
    uint8_t m[2048];
    memcpy(m,a->frame,a->size);
    if (corrupt) m[a->size-1]^=1;
    aw_in(&b->ctx,m,a->size,&ep,sizeof addr);
}
static int port(struct end *a) {
    struct sockaddr_in addr;
    memcpy(&addr,&a->c.peer[0].ep,sizeof addr);
    return ntohs(addr.sin_port);
}
/* Для проверки awg_run_fd хватает труб. На первом poll готова смена
 * сети, после второго bind — остановка. Настоящих сокетов здесь нет. */
static int tun[2],stop[2],network[2],prepared=-1,opens,binds,refuse;
int __wrap_socket(int family,int type,int proto) {
    assert(family==AF_INET && (type&SOCK_NONBLOCK) && proto==IPPROTO_UDP);
    opens++;
    return dup(tun[0]);
}
static int protect(void *arg,int fd) {
    assert(arg==tun && fcntl(fd,F_GETFD)>=0);
    prepared=fd;
    return refuse;
}
int __wrap_bind(int fd,const struct sockaddr *addr,socklen_t len) {
    assert(prepared==fd && addr->sa_family==AF_INET && len==sizeof(struct sockaddr_in));
    prepared=-1;
    if (++binds==2) assert(write(stop[1],"s",1)==1);
    return 0;
}
static void run_fd(void) {
    const char profile[]="[Interface]\nPrivateKey=AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n"
        "[Peer]\nPublicKey=BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=\nAllowedIPs=10.0.0.0/8\n";
    assert(pipe(tun)==0 && pipe(stop)==0 && pipe(network)==0);
    struct awg_fd_options o={tun[0],stop[0],protect,tun,NULL,network[0],1};
    assert(fcntl(tun[0],F_SETFL,O_NONBLOCK)==0 && fcntl(network[0],F_SETFL,O_NONBLOCK)==0);
    assert(write(network[1],"n",1)==1);
    alarm(5);
    assert(awg_run_fd(&o,profile,3)==2 && opens==0);
    assert(!awg_run_fd(&o,profile,strlen(profile)) && opens==2 && binds==2);
    refuse=1;
    assert(awg_run_fd(&o,profile,strlen(profile))==1 && opens==3 && binds==2);
    assert(fcntl(prepared,F_GETFD)<0);
    alarm(0);
    for (int i=0;i<2;i++) assert(!close(tun[i]) && !close(stop[i]) && !close(network[i]));
}
static void routes(void) {
    static struct end a;
    memset(a.sec.priv,3,32);
    a.c.peer_n=2; a.c.aips_n=2;
    for (int i=0;i<2;i++) {
        struct awg_peer *p=&a.c.peer[i];
        uint8_t priv[32];
        memset(priv,i+4,32);
        assert(!sc_x25519_base(p->pub,priv));
        p->ep_len=sizeof(struct sockaddr_in);
        p->ep.ss_family=AF_INET;
        p->aip_n=1; p->aip_first=i;
    }
    a.c.aips[0]=(struct awg_prefix){AF_INET,0,{0}};
    a.c.aips[1]=(struct awg_prefix){AF_INET,17,{10,9,128}};
    a.ctx.now=1000; a.ctx.arg=&a; a.ctx.state=state;
    a.ctx.send=send_frame; a.ctx.deliver=deliver;
    assert(!aw_start(&a.ctx,&a.c,&a.sec));
    uint8_t ip[1421]={0x45,[2]=5,[3]=141,[16]=10,[17]=9,[18]=128};
    aw_out(&a.ctx,ip,sizeof ip);
    assert(!a.sent);
    ip[2]=0; ip[3]=20;
    for (int i=0;i<34;i++) aw_out(&a.ctx,ip,20);
    assert(a.sent==1 && a.ctx.peer[1].queued==32 && !a.ctx.peer[0].queued);
    for (int i=0;i<3;i++) { a.ctx.now=a.ctx.peer[1].retry; aw_tick(&a.ctx); }
    assert(!a.down);
    ip[18]=127;
    aw_out(&a.ctx,ip,20);
    assert(a.ctx.peer[0].queued==1);
    for (int i=0;i<3;i++) { a.ctx.now=a.ctx.peer[0].retry; aw_tick(&a.ctx); }
    assert(a.down==1);
    aw_close(&a.ctx);
}
int main(void) {
    vectors();
    routes();
    run_fd();
    static struct end a,b;
    memset(a.sec.priv,3,32); memset(b.sec.priv,5,32);
    memset(a.sec.psk,1,32); memset(b.sec.psk,1,32);
    start(&a,&b); start(&b,&a);
    struct aw_peer *p=&a.ctx.peer[0];
    uint8_t ip[20]={0x45,0,0,20,[12]=10,[16]=11};
    aw_out(&a.ctx,ip,sizeof ip);
    assert(aw_tick(&a.ctx)==-1 && !a.sent);
    ip[16]=10;
    aw_out(&a.ctx,ip,sizeof ip);
    assert(a.size==148 && p->queued==1 && p->retry>=6000 && p->retry<=6333);
    b.ctx.count=32; b.ctx.load_until=30000;
    pass(&a,&b,555,0);
    assert(b.size==64 && aw_get(b.frame)==3);
    pass(&b,&a,777,1); assert(!p->cookie_until);
    pass(&b,&a,777,0); assert(p->cookie_until==121000);
    a.ctx.now=b.ctx.now=p->retry; aw_tick(&a.ctx);
    assert(a.sent==2);
    pass(&a,&b,555,0);
    assert(b.size==92 && b.sent==2 && !b.ctx.peer[0].current.local);
    b.ctx.now+=100;
    pass(&a,&b,555,0); assert(b.sent==2); /* тот же TAI64N */
    pass(&b,&a,777,0);
    assert(!p->queued && !p->retry && a.size==64 && aw_get(a.frame)==4 && port(&a)==777);
    pass(&a,&b,999,1); assert(!b.received && port(&b)==555);
    pass(&a,&b,999,0); assert(b.received==1 && port(&b)==999);
    pass(&a,&b,111,0); assert(b.received==1 && port(&b)==999);
    ip[12]=11;
    aw_out(&a.ctx,ip,sizeof ip);
    pass(&a,&b,999,0); assert(b.received==1);
    assert(aw_tick(&b.ctx)==10000);
    b.ctx.now+=10000; aw_tick(&b.ctx);
    assert(b.size==32 && b.sent==3);
    pass(&b,&a,777,0);
    assert(!p->silence && aw_tick(&a.ctx)==180000);
    a.ctx.now=p->current.refresh_tx; ip[12]=10;
    aw_out(&a.ctx,ip,sizeof ip);
    assert(p->retry && a.size==148);
    for (int i=0;i<24 && p->retry;i++) { a.ctx.now=p->retry; aw_tick(&a.ctx); }
    assert(a.down==1 && !p->retry && !p->hs.index && !p->current.local && aw_tick(&a.ctx)==-1);
    aw_close(&a.ctx); aw_close(&b.ctx);
    a.c.peer[0].keepalive=25*65537;
    a.up=0; a.sent=0;
    start(&a,&b);
    assert(aw_tick(&a.ctx)>0 && a.sent==1 && p->persistent==26000);
    aw_close(&a.ctx);
    puts("awg-unit: BLAKE2s, CPS, защита fd, смена сети, cookie, ответчик, повторы, AllowedIPs, roaming, rekey и таймеры — OK");
}
