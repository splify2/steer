/* SPDX-License-Identifier: GPL-3.0-only
 * Independent test peer only. No library from this file enters the runtime.
 * The only link is one inherited datagram socket to the host TCP fixture. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <lwip/netif.h>
#include <lwip/tcpip.h>
#include <lwip/sockets.h>

struct payload { int fd; const uint8_t *data; size_t len; };
static int wire;
static sem_t initialized;
static struct netif link_interface;

static err_t transfer_packet(struct pbuf *p) {
    unsigned char packet[2048];
    assert(p->tot_len<=sizeof packet);
    assert(pbuf_copy_partial(p,packet,p->tot_len,0)==p->tot_len);
    ssize_t n=send(wire,packet,p->tot_len,MSG_NOSIGNAL);
    return n==p->tot_len ? ERR_OK : ERR_IF;
}
static err_t ipv4(struct netif *dev,struct pbuf *p,const ip4_addr_t *dest) {
    (void)dev; (void)dest;
    return transfer_packet(p);
}
static err_t ipv6(struct netif *dev,struct pbuf *p,const ip6_addr_t *dest) {
    (void)dev; (void)dest;
    return transfer_packet(p);
}
static err_t configure(struct netif *dev) {
    dev->name[0]='s'; dev->name[1]='t';
    dev->output=ipv4;
    dev->output_ip6=ipv6;
    dev->mtu=1500;
    return ERR_OK;
}
static void setup(void *arg) {
    (void)arg;
    ip4_addr_t addr,mask,gw;
    ip6_addr_t addr6;
    assert(ip4addr_aton("192.0.2.1",&addr) && ip4addr_aton("255.255.255.0",&mask));
    assert(ip4addr_aton("192.0.2.254",&gw) && ip6addr_aton("2001:db8::1",&addr6));
    assert(netif_add(&link_interface,&addr,&mask,&gw,NULL,configure,tcpip_input));
    netif_ip6_addr_set(&link_interface,1,&addr6);
    netif_ip6_addr_set_state(&link_interface,1,IP6_ADDR_PREFERRED);
    netif_set_default(&link_interface);
    netif_set_link_up(&link_interface);
    netif_set_up(&link_interface);
    assert(!sem_post(&initialized));
}
static void *receive(void *arg) {
    (void)arg;
    for (;;) {
        unsigned char packet[2048];
        ssize_t n=recv(wire,packet,sizeof packet,MSG_TRUNC);
        if (n<0 && errno==EINTR) continue;
        assert(n>0 && (size_t)n<=sizeof packet);
        struct pbuf *p=pbuf_alloc(PBUF_RAW,(u16_t)n,PBUF_RAM);
        assert(p && !pbuf_take(p,packet,(u16_t)n));
        assert(tcpip_input(p,&link_interface)==ERR_OK);
    }
    return NULL;
}
static void *upload(void *arg) {
    const struct payload *p=arg;
    for (size_t i=0;i<p->len;) {
        ssize_t n=lwip_send(p->fd,p->data+i,p->len-i,0);
        assert(n>0);
        i+=(size_t)n;
    }
    return NULL;
}
void mobile_lwip_peer(int fd,int v6,const uint8_t *data,size_t len) {
    wire=fd;
    assert(!sem_init(&initialized,0,0));
    tcpip_init(setup,NULL);
    assert(!sem_wait(&initialized));
    pthread_t reader,writer;
    assert(!pthread_create(&reader,NULL,receive,NULL));
    int af=v6 ? AF_INET6 : AF_INET;
    int sock=lwip_socket(af,SOCK_STREAM,IPPROTO_TCP);
    assert(sock>=0);
    struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(31009)};
    struct sockaddr_in remote={.sin_family=AF_INET,.sin_port=htons(443)};
    struct sockaddr_in6 local6={.sin6_family=AF_INET6,.sin6_port=htons(31009)};
    struct sockaddr_in6 remote6={.sin6_family=AF_INET6,.sin6_port=htons(443)};
    assert(inet_pton(AF_INET,"192.0.2.1",&local.sin_addr)==1);
    assert(inet_pton(AF_INET,"192.0.2.2",&remote.sin_addr)==1);
    assert(inet_pton(AF_INET6,"2001:db8::1",&local6.sin6_addr)==1);
    assert(inet_pton(AF_INET6,"2001:db8::2",&remote6.sin6_addr)==1);
    socklen_t address_size=v6 ? sizeof local6 : sizeof local;
    assert(!lwip_bind(sock,v6?(struct sockaddr *)&local6:(struct sockaddr *)&local,address_size));
    assert(!lwip_connect(sock,v6?(struct sockaddr *)&remote6:(struct sockaddr *)&remote,address_size));
    struct payload transfer={sock,data,len};
    assert(!pthread_create(&writer,NULL,upload,&transfer));
    unsigned char buf[8192];
    for (size_t i=0;i<len;) {
        ssize_t n=lwip_recv(sock,buf,sizeof buf,0);
        assert(n>0 && (size_t)n<=len-i && !memcmp(buf,data+i,(size_t)n));
        i+=(size_t)n;
    }
    assert(!pthread_join(writer,NULL));
    assert(lwip_recv(sock,buf,sizeof buf,0)==0);
    assert(!lwip_close(sock));
    /* lwIP tcpip_thread has process lifetime. The parent joins this disposable
     * peer process and verifies that the Steer worker released its session. */
    printf("PASS lwIP IPv%d, %zu bytes each way and clean EOF\n",v6?6:4,len);
    fflush(stdout);
}
