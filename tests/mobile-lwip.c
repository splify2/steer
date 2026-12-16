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

#ifdef STEER_MOBILE_FLOW
#include "../experimental/mobile/packet_flow.h"
/* The independent peer uses separate send and receive threads. Serialize
 * the same flow object, never holding the lock during socket or lwIP IO. */
static pthread_mutex_t flow_lock=PTHREAD_MUTEX_INITIALIZER;
static struct steer_packet_flow *flow;
static unsigned from_peer,to_peer;
static void bridge(unsigned char *packet,size_t len,int incoming) {
    int family=packet[0]>>4==4 ? AF_INET : AF_INET6;
    assert(!pthread_mutex_lock(&flow_lock));
    if (incoming) {
        uint64_t read=steer_packet_read_begin(flow);
        struct steer_packet_bytes input={packet,len};
        assert(read && !steer_packet_read_vectors(flow,read,&input,1,&family,1));
        memset(packet,0,len);
        size_t used=0;
        int af=0;
        assert(!steer_packet_pop(flow,packet,len,&used,&af) && used==len && af==family);
        ++from_peer;
    } else {
        struct steer_mobile_packet batch[STEER_MOBILE_BATCH];
        assert(!steer_packet_push(flow,(struct steer_mobile_packet){packet,len,family}));
        size_t n=0;
        uint64_t write=steer_packet_write_begin(flow,batch,&n);
        assert(write && n==1 && batch[0].family==family && batch[0].length==len);
        memcpy(packet,batch[0].bytes,len);
        assert(!steer_packet_write_complete(flow,write,1));
        ++to_peer;
    }
    assert(!pthread_mutex_unlock(&flow_lock));
}
#endif

struct payload { int fd; const uint8_t *data; size_t len; };
static int wire;
static sem_t initialized,refused;
static struct netif link_interface;

static err_t transfer_packet(struct pbuf *p) {
    unsigned char packet[2048];
    assert(p->tot_len<=sizeof packet);
    assert(pbuf_copy_partial(p,packet,p->tot_len,0)==p->tot_len);
#ifdef STEER_MOBILE_FLOW
    bridge(packet,p->tot_len,1);
#endif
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
#ifdef STEER_MOBILE_FLOW
        bridge(packet,(size_t)n,0);
#endif
        /* ICMP port unreachable in response to the denied flow. */
        if ((n>=56 && (packet[0]>>4)==4 && packet[9]==1 && packet[20]==3 && packet[21]==3) ||
            (n>=96 && (packet[0]>>4)==6 && packet[6]==58 && packet[40]==1 && packet[41]==4))
            assert(!sem_post(&refused));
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
#ifdef STEER_MOBILE_FLOW
    flow=steer_packet_flow_create(1500);
    assert(flow && !steer_packet_flow_start(flow));
#endif
    assert(!sem_init(&initialized,0,0));
    assert(!sem_init(&refused,0,0));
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
    /* The host fixture validates each datagram against the next portion
     * of the stream and echoes it back as a single packet. Both address
     * families stay inside the socketpair, including the packetFlow build. */
    int udp=lwip_socket(af,SOCK_DGRAM,IPPROTO_UDP);
    assert(udp>=0);
    local.sin_port=local6.sin6_port=htons(31007);
    assert(!lwip_bind(udp,v6?(struct sockaddr *)&local6:(struct sockaddr *)&local,address_size));
    assert(!lwip_connect(udp,v6?(struct sockaddr *)&remote6:(struct sockaddr *)&remote,address_size));
    unsigned char reply[1500];
    const size_t sizes[]={1,37,723,1400};
    size_t off=0;
    for (size_t i=0;i<sizeof sizes/sizeof *sizes;i++) {
        assert(off+sizes[i]<=len);
        assert(lwip_send(udp,data+off,sizes[i],0)==(ssize_t)sizes[i]);
        assert(lwip_recv(udp,reply,sizeof reply,0)==(ssize_t)sizes[i]);
        assert(!memcmp(reply,data+off,sizes[i]));
        off+=sizes[i];
    }
    assert(!lwip_close(udp));
    /* As in datagrams() in hosttcpmatch, the next flow revokes the first
     * session. Closing the peer's UDP socket alone does not signal a FIN. */
    udp=lwip_socket(af,SOCK_DGRAM,IPPROTO_UDP);
    assert(udp>=0);
    local.sin_port=local6.sin6_port=htons(31001);
    assert(!lwip_bind(udp,v6?(struct sockaddr *)&local6:(struct sockaddr *)&local,address_size));
    assert(!lwip_connect(udp,v6?(struct sockaddr *)&remote6:(struct sockaddr *)&remote,address_size));
    assert(lwip_send(udp,data+off,1,0)==1);
    assert(!sem_wait(&refused));
    assert(!lwip_close(udp));
    printf("PASS lwIP IPv%d UDP, four datagrams, %zu bytes each way, revocation and ICMP\n",v6?6:4,off);
    local.sin_port=local6.sin6_port=htons(31009);
    assert(!lwip_bind(sock,v6?(struct sockaddr *)&local6:(struct sockaddr *)&local,address_size));
    assert(!lwip_connect(sock,v6?(struct sockaddr *)&remote6:(struct sockaddr *)&remote,address_size));
    struct payload transfer={sock,data,len};
    assert(!pthread_create(&writer,NULL,upload,&transfer));
    unsigned char buf[8192];
    for (size_t i=0;i<len;) {
        ssize_t n=lwip_recv(sock,buf,sizeof buf,0);
        assert(n>0 && (size_t)n<=len-i && !memcmp(buf,data+i,(size_t)n));
#ifdef STEER_MOBILE_FLOW
        if (i<len/2 && i+(size_t)n>=len/2) {
            /* Pause the owner between packets of an established connection.
             * A prior framework read returns after the wake notification. */
            assert(!pthread_mutex_lock(&flow_lock));
            uint64_t late=steer_packet_read_begin(flow);
            uint64_t wake=steer_packet_flow_suspend(flow);
            assert(late && wake && !steer_packet_flow_resume(flow,wake,1500));
            assert(steer_packet_read_complete(flow,late,NULL,0)==STEER_PACKET_STALE);
            assert(!pthread_mutex_unlock(&flow_lock));
            printf("PASS packetFlow sleep/wake on established IPv%d TCP\n",v6?6:4);
        }
#endif
        i+=(size_t)n;
    }
    assert(!pthread_join(writer,NULL));
    assert(lwip_recv(sock,buf,sizeof buf,0)==0);
    assert(!lwip_close(sock));
    /* lwIP tcpip_thread has process lifetime. The parent joins this disposable
     * peer process and verifies that the Steer worker released its session. */
    printf("PASS lwIP IPv%d, %zu bytes each way and clean EOF\n",v6?6:4,len);
#ifdef STEER_MOBILE_FLOW
    pthread_mutex_lock(&flow_lock);
    assert(from_peer>0 && to_peer>0);
    printf("PASS packetFlow: %u incoming, %u outgoing IPv%d packets\n",from_peer,to_peer,v6?6:4);
    pthread_mutex_unlock(&flow_lock);
#endif
    fflush(stdout);
}
