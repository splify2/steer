/* HTTPS передаёт только открытый X25519. Право на ключ подтверждает xlink. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "xsinvite.h"
#include "xsservice.h"
#include "xspath.h"
#include "httpc.h"
#include "reality.h"
#include "wipe.h"

struct reply { uint8_t b[39+64+4098+XP_MAX]; size_t n; };
static int receive(void *arg, const void *buf, size_t n) {
    struct reply *r = arg;
    if (n > sizeof(r->b) - r->n) return -1;
    memcpy(r->b+r->n,buf,n);
    r->n += n;
    return 0;
}
static int request(const uint8_t *t, size_t target_n, struct xs_conf *c, struct xs_secrets *sec) {
    char ip[INET_ADDRSTRLEN], url[100], pin[72] = "sha256:";
    uint8_t req[64], zero[32] = {0};
    struct reply reply = {0};
    unsigned port = ((unsigned)t[4]<<8) | t[5];
    if (!port || !inet_ntop(AF_INET,t,ip,sizeof ip) || !memcmp(t+70,zero,32) ||
        !memcmp(t+6,zero,32) || xc_x25519_keypair(sec->priv,req+32)) return -1;
    memcpy(req,t+6,32);
    snprintf(url,sizeof url,"https://%s:%u/v2/bootstrap",ip,port);
    struct http_req q = { .url=url, .method="POST", .body=req, .body_n=sizeof req,
        .headers="Content-Type: application/octet-stream\r\n", .body_cb=receive, .cb_arg=&reply,
        .max_body=sizeof reply.b, .max_redirects=-1, .total_ms=15000, .roots=getenv("XSTEER_CA_FILE") };
    if (memcmp(t+38,zero,32)) {
        for (size_t j=0;j<32;j++) snprintf(pin+7+2*j,3,"%02x",t[38+j]);
        q.roots=pin;
    }
    struct http_resp resp = {0};
    int bad = http_get(&q,&resp,NULL,0) || resp.status!=200;
    http_resp_free(&resp);
    steer_wipe(req,sizeof req);
    uint8_t *b=reply.b;
    if (bad || reply.n<38 || (memcmp(b,"XSB2",4) && memcmp(b,"XSB3",4)) || memcmp(b+4,t+70,32) ||
        b[37]>64 || reply.n < 38u+b[37]) return -1;
    size_t offset=38u+b[37];
    for (int j=0;j<b[37];j++) if (b[38+j]<32 || b[38+j]==127) return -1;
    struct xp_list list;
    unsigned index=b[36]&63;
    if (b[3]=='3') {
        if (index || offset>=reply.n) return -1;
        index=b[offset++];
    }
    if (b[36]&64) {
        if (reply.n-offset<2) return -1;
        size_t len=(size_t)b[offset]*256+b[offset+1];
        offset+=2;
        if (!len || len>4096 || len>reply.n-offset) return -1;
        char pem[5500];
        static const char digits[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t j=0;
        for (size_t i=0;i<len;i+=3) {
            unsigned w=(unsigned)b[offset+i]<<16;
            if (i+1<len) w|=(unsigned)b[offset+i+1]<<8;
            if (i+2<len) w|=b[offset+i+2];
            pem[j++]=digits[w>>18];pem[j++]=digits[(w>>12)&63];
            pem[j++]=i+1<len?digits[(w>>6)&63]:'=';
            pem[j++]=i+2<len?digits[w&63]:'=';
        }
        pem[j]=0;
        if (xs_set_ca(c,pem)) return -1;
        offset+=len;
    }
    memcpy(c->trust.root,t+70,32);
    if (xp_verify(&list,b+offset,reply.n-offset,&c->trust,(uint64_t)time(NULL)) ||
        index>=list.count || !(list.node[index].modes&1)) return -1;
    struct xp_node *node=&list.node[index];
    if (target_n>102) {
        int found=0;
        for (unsigned j=0;j<list.count;j++)
            if (!memcmp(&list.node[j].addr,t,4) && strlen(list.node[j].name)==target_n-102 &&
                !memcmp(list.node[j].name,t+102,target_n-102)) found=1;
        if (!found || !*node->name) return -1;
    }
    if (c->ca_len && (!*node->name || !(node->modes&2))) return -1;
    memcpy(c->trust.expected,node->name,sizeof(node->name));
    c->trust.names_until=list.end;
    memcpy(c->label,b+38,b[37]);
    memcpy(c->nodes,b+offset,reply.n-offset);
    c->nodes_n=reply.n-offset;
    c->trust.enabled=sec->provider=sec->has_priv=1;
    c->addr=0x0a4d0002;
    c->addr_plen=24;
    strcpy(c->transport,c->ca_len?"quic":"auto");
    c->peer_n=1;
    struct xs_peer *pe=&c->peer[0];
    memcpy(pe->pub,node->key,32);
    if (!inet_ntop(AF_INET,&node->addr,pe->endpoint,sizeof pe->endpoint)) return -1;
    pe->endpoint_port=node->port;
    pe->allowed_n=1;
    pe->allowed[0]=(struct xs_allowed){0x0a4d0000,0xffffff00,24};
    if (*node->name) {
        pe->allowed[0]=(struct xs_allowed){0x0a4c0000,0xfffe0000,15};
        c->addr_plen=15;
    }
    return (b[36]&128) ? 1 : 0;
}
int xs_bootstrap(const char *link, const char *path) {
    struct stat st;
    if (lstat(path,&st)==0 || errno!=ENOENT) return 1;
    uint8_t body[XS_PROFILE_PAD];
    size_t n=0;
    int kind=xs_invite_open(link,getenv("XSTEER_PIN"),body,&n);
    struct xs_conf c={0};
    struct xs_secrets sec={0};
    int rc=1;
    if (kind==1) {
        int settings=request(body,n,&c,&sec);
        if (!settings) rc=xs_enroll_new(&c,&sec,path);
        if (settings==1) rc=xs_save_settings(&c,&sec,path);
    } else if (kind==2) {
        char err[256];
        uint8_t key[32];
        struct xs_cert cert;
        if (!xs_conf_parse((char *)body,n,XS_ROLE_SPOKE,&c,&sec,err,sizeof err) && c.trust.enabled &&
            !xc_x25519_public(sec.priv,key) &&
            !xs_cert_verify(&c.trust,c.trust.chain,c.trust.chain_n,key,0,XS_TUN,(uint64_t)time(NULL),&cert)) {
            int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
            if (fd>=0) {
                rc=write(fd,body,n)!=(ssize_t)n;
                if (close(fd)) rc=1;
                if (rc) unlink(path);
            }
        }
    }
    xs_conf_wipe(&sec);
    steer_wipe(body,sizeof body);
    if (rc==1) fprintf(stderr,"Настройка отклонена. Проверьте приглашение, PIN и сертификат.\n");
    return rc;
}
