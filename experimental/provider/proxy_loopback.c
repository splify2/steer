/* SPDX-License-Identifier: GPL-3.0-only
 * One serial lab worker and one immutable loopback target. No hostname
 * resolution, external listener, arbitrary destination or production API. */
#define _GNU_SOURCE
#include "proxy_lab.h"
#include "lab_tls.h"
#include "wipe.h"
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

static int timeout(int fd){
    struct timeval t={.tv_sec=4};
    return !setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t)&&
           !setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t);
}
static struct sockaddr_in local(unsigned port){
    return (struct sockaddr_in){.sin_family=AF_INET,.sin_port=htons((uint16_t)port),
                                .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
}
static int allowed(const struct lab_adapter *a,const struct proxy_target *t){
    return a->port==t->port&&((t->type==1&&t->size==4&&!memcmp(t->address,"\177\0\0\1",4))||
        (t->type==3&&((t->size==9&&!memcmp(t->address,"127.0.0.1",9))||
        (t->size==16&&!memcmp(t->address,"destination.test",16)))));
}
static int dial(const struct lab_adapter *a,const struct proxy_request *r){
    if(!allowed(a,&r->target))return -1;
    struct sockaddr_in addr=local(a->port);
    int fd=socket(AF_INET,r->udp?SOCK_DGRAM:SOCK_STREAM,0);
    if(fd<0)return -1;
    if(timeout(fd)&&!connect(fd,(struct sockaddr *)&addr,sizeof addr))return fd;
    close(fd);return -1;
}
static int transfer(struct lab_session *s,uint8_t *p,size_t n,int writing){
    if(s->tls){
        uint32_t events;
        return steer_lab_tls_io(s->tls,writing,p,(uint32_t)n,&events);
    }
    return (int)(writing?send(s->fd,p,n,MSG_NOSIGNAL):recv(s->fd,p,n,0));
}
static int full(struct lab_session *s,uint8_t *p,size_t n,int writing){
    while(n){
        int rc=transfer(s,p,n,writing);
        if(rc<=0)return 0;
        p+=rc;n-=(size_t)rc;
    }
    return 1;
}
int lab_read(struct lab_session *s,uint8_t *p,size_t n){return full(s,p,n,0);}
int lab_write(struct lab_session *s,const uint8_t *p,size_t n){return full(s,(uint8_t *)p,n,1);}

static int header(struct lab_session *s,struct proxy_request *r){
    struct lab_adapter *a=s->adapter;
    uint8_t h[8192];
    for(size_t n=1;n<=sizeof h;n++){
        if(!lab_read(s,h+n-1,1))return 0;
        enum proxy_result status;
        switch(a->family){
        case SOCKS4: status=proxy_socks4(h,n,r);break;
        case HTTP:
            if(n<4||memcmp(h+n-4,"\r\n\r\n",4))continue;
            status=proxy_connect(h,n,*a->credential?(const char *)a->credential:NULL,r);
            if(status==PROXY_DENIED){
                static const uint8_t reply[]="HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\n\r\n";
                lab_write(s,reply,sizeof reply-1);
            }
            break;
        case TROJAN: status=proxy_trojan(h,n,a->credential,r);break;
        case SHADOW: status=proxy_address(h,n,r);break;
        default: return 0;
        }
        if(status!=PROXY_MORE)return status==PROXY_OK;
    }
    return 0;
}
static int trojan_read(struct lab_session *s,uint8_t *buf,size_t cap){
    uint8_t h[259],size[4];
    struct proxy_request r;
    for(size_t n=1;n<=sizeof h;n++){
        if(!lab_read(s,h+n-1,1))return -1;
        enum proxy_result status=proxy_address(h,n,&r);
        if(status==PROXY_MORE)continue;
        if(status!=PROXY_OK||!allowed(s->adapter,&r.target)||!lab_read(s,size,4)||
           size[2]!=13||size[3]!=10||get16(size)>cap||!lab_read(s,buf,get16(size)))return -1;
        return (int)get16(size);
    }
    return -1;
}
static int upload(struct lab_session *s,int udp,uint8_t *b,size_t cap){
    if(s->adapter->family==VMESS)return lab_vm_read(s,b,cap);
    if(s->adapter->family==SHADOW&&s->adapter->alg)return lab_ss_read(s,b,cap);
    if(udp)return trojan_read(s,b,cap);
    return transfer(s,b,cap,0);
}
static int download(struct lab_session *s,int udp,uint8_t *b,size_t n){
    if(s->adapter->family==VMESS)return lab_vm_write(s,b,n);
    if(s->adapter->family==SHADOW&&s->adapter->alg)return lab_ss_write(s,b,n);
    if(udp){
        uint8_t head[]={1,127,0,0,1,0,0,0,0,13,10};
        set16(head+5,s->adapter->port);set16(head+7,(unsigned)n);
        if(!lab_write(s,head,sizeof head))return 0;
    }
    return lab_write(s,b,n);
}
static void relay(struct lab_session *s,struct lab_session *out,int udp,uint8_t *buf){
    struct pollfd fds[2]={{s->fd,POLLIN,0},{out->fd,POLLIN,0}};
    for(;;){
        int pending=fds[0].fd>=0&&steer_lab_tls_pending(s->tls);
        int ready=poll(fds,2,pending?0:4000);
        if(ready<0||(!pending&&!ready))return;
        if(pending||fds[0].revents){
            int n=upload(s,udp,buf,65536);
            if(n<0)return;
            if(!n){
                if(udp||shutdown(out->fd,SHUT_WR))return;
                fds[0].fd=-1;
            }else if(!lab_write(out,buf,(size_t)n))return;
        }
        if(fds[1].revents){
            int n=transfer(out,buf,16383,0);
            if(n<0)return;
            if(!n){
                if(!udp&&s->adapter->family==VMESS)(void)lab_vm_write(s,buf,0);
                return;
            }
            if(!download(s,udp,buf,(size_t)n))return;
        }
    }
}
static void session(struct lab_session *s){
    struct lab_adapter *a=s->adapter;
    struct proxy_request r;
    uint8_t reply[38],buf[65536];
    int first=0;
    if(a->family==VMESS){
        if(!lab_vm_begin(s,&r,reply))return;
    }else if(a->family==SHADOW&&a->alg){
        first=lab_ss_begin(s,&r,buf,sizeof buf);
        if(first<0)return;
    }else if(!header(s,&r))return;
    struct lab_session out={.fd=dial(a,&r)};
    if(out.fd<0)return;
    static const uint8_t success[]="HTTP/1.1 200 Connection Established\r\n\r\n";
    static const uint8_t granted[8]={0,90};
    if((a->family!=HTTP||lab_write(s,success,sizeof success-1))&&
       (a->family!=SOCKS4||lab_write(s,granted,8))&&
       (a->family!=VMESS||lab_write(s,reply,sizeof reply))&&
       (!first||lab_write(&out,buf+r.consumed,(size_t)first-r.consumed)))
        relay(s,&out,r.udp,buf);
    close(out.fd);
}
static void datagram(struct lab_adapter *a,int fd){
    uint8_t buf[65536];
    struct sockaddr_in peer;
    socklen_t sl=sizeof peer;
    ssize_t n=recvfrom(fd,buf,sizeof buf,0,(struct sockaddr *)&peer,&sl);
    if(n<=0||peer.sin_addr.s_addr!=htonl(INADDR_LOOPBACK))return;
    int len=lab_ss_packet(a,buf,(size_t)n,0);
    size_t off=a->alg?sc_aead_key_len(a->alg):0;
    struct proxy_request r;
    if(len<=0||proxy_address(buf+off,(size_t)len,&r)!=PROXY_OK||r.consumed>=(size_t)len)return;
    r.udp=1;
    int out=dial(a,&r);
    if(out<0)return;
    size_t pos=off+r.consumed;
    if(send(out,buf+pos,(size_t)len-r.consumed,0)==len-(ssize_t)r.consumed){
        n=recv(out,buf+pos,sizeof buf-pos-16,0);
        if(n>0){
            size_t wire=pos+(size_t)n+(off?16:0);
            if(lab_ss_packet(a,buf,wire,1)>0)sendto(fd,buf,wire,0,(struct sockaddr *)&peer,sl);
        }
    }
    close(out);
}
static int unhex(uint8_t *out,const char *s,size_t n){
    if(!s||strlen(s)!=2*n)return 0;
    const char *digits="0123456789abcdef";
    for(size_t i=0;i<n;i++){
        const char *a=strchr(digits,s[2*i]),*b=strchr(digits,s[2*i+1]);
        if(!a||!b)return 0;
        out[i]=(uint8_t)((a-digits)*16+(b-digits));
    }
    return 1;
}
static int config(struct lab_adapter *a,const char *name,const char *secret){
    if(!strcmp(name,"socks4")){a->family=SOCKS4;return 1;}
    if(!strcmp(name,"http-noauth")){a->family=HTTP;return 1;}
    if(!secret||!*secret||strlen(secret)>=sizeof a->credential)return 0;
    if(!strcmp(name,"http")){
        a->family=HTTP;
        strcpy((char *)a->credential,secret);return 1;
    }
    if(!strcmp(name,"trojan")){
        a->family=TROJAN;
        uint8_t h[28];
        if(sc_hash(SC_SHA224,secret,strlen(secret),h))return 0;
        for(size_t i=0;i<28;i++)snprintf((char *)a->credential+2*i,3,"%02x",h[i]);
        steer_wipe(h,sizeof h);
        return 1;
    }
    if(!strcmp(name,"vmess")){
        a->family=VMESS;
        uint8_t uuid[16];
        return unhex(uuid,secret,16)&&!px_vmess_cmdkey(uuid,a->credential);
    }
    a->family=SHADOW;
    if(!strcmp(name,"none"))return 1;
    a->modern=!strncmp(name,"2022-blake3-",12);
    if(a->modern)name+=12;
    if(!strcmp(name,"aes-128-gcm"))a->alg=SC_AES128_GCM;
    else if(!strcmp(name,"aes-256-gcm"))a->alg=SC_AES256_GCM;
    else if(!strcmp(name,a->modern?"chacha20-poly1305":"chacha20-ietf-poly1305"))a->alg=SC_CHACHA20_POLY1305;
    else return 0;
    size_t n=sc_aead_key_len(a->alg);
    if(!a->modern)return !px_ss_evp_key(secret,a->credential,n);
    const char *relay=getenv("STEER_D4_RELAY");
    a->multi=relay!=NULL;
    return unhex(a->credential,secret,n)&&(!relay||(a->alg!=SC_CHACHA20_POLY1305&&unhex(a->relay,relay,n)));
}
int main(int argc,char **argv){
    struct lab_adapter a={0};
    if(argc!=4||!config(&a,argv[1],getenv("STEER_D4_SECRET")))return 2;
    char *end;
    unsigned long port=strtoul(argv[2],&end,10);
    if(*end||!port||port>65535)return 2;
    a.port=(uint16_t)port;
    int udp=!strcmp(argv[3],"udp"),tls=!strcmp(argv[3],"tls");
    if((udp&&(a.family!=SHADOW||a.modern))||(a.family==TROJAN&&!tls)||
       (!udp&&!tls&&strcmp(argv[3],"tcp")))return 2;
    struct steer_lab_tls_server *ctx=NULL;
    if(tls&&!(ctx=steer_lab_tls_server_create(getenv("STEER_LAB_CERT"),getenv("STEER_LAB_KEY"))))return 2;
    struct sockaddr_in addr=local(0);
    socklen_t n=sizeof addr;
    int listener=socket(AF_INET,udp?SOCK_DGRAM:SOCK_STREAM,0);
    if(listener<0||bind(listener,(struct sockaddr *)&addr,n)||(!udp&&listen(listener,4))||
       getsockname(listener,(struct sockaddr *)&addr,&n))return 2;
    signal(SIGPIPE,SIG_IGN);
    printf("READY %u\n",(unsigned)ntohs(addr.sin_port));fflush(stdout);
    struct pollfd fds[]={{listener,POLLIN,0},{STDIN_FILENO,POLLIN,0}};
    while(poll(fds,2,30000)>0&&!fds[1].revents){
        if(udp){datagram(&a,listener);continue;}
        struct lab_session s={.adapter=&a,.fd=accept(listener,NULL,NULL)};
        if(s.fd<0)break;
        if(timeout(s.fd)&&(!ctx||(s.tls=steer_lab_tls_open(ctx,s.fd))))session(&s);
        lab_cipher_free(&s.rx);lab_cipher_free(&s.tx);
        if(s.tls){steer_lab_tls_shutdown(s.tls);steer_lab_tls_close(s.tls);}
        close(s.fd);
    }
    steer_lab_tls_server_free(ctx);steer_wipe(&a,sizeof a);close(listener);
    return 0;
}
