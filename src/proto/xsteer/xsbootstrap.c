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
#include "xsfd.h"
#include "xsservice.h"
#include "xspath.h"
#include "httpc.h"
#include "reality.h"
#include "wipe.h"

struct reply { uint8_t b[39+64+XP_MAX+2048]; size_t n; };
static int receive(void *arg, const void *buf, size_t n) {
    struct reply *r = arg;
    if (n > sizeof(r->b) - r->n) return -1;
    memcpy(r->b+r->n,buf,n);
    r->n += n;
    return 0;
}
static int prepare(int fd, void *arg) {
    struct xs_conf *c=arg;
    return c->protect ? c->protect(c->protect_arg,fd) : 0;
}
static int request(const uint8_t *t, size_t tn, struct xs_conf *c, struct xs_secrets *sec) {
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
    int rc = http_get_prepared(&q,&resp,NULL,0,NULL,prepare,c);
    /* Смена резервного листа на ACME. Повторяем только неудачное
     * рукопожатие, до отправки POST, с проверкой цепочки и IP. */
    if (rc==HTTPC_ETLS && q.roots==pin && !resp.status && !reply.n) {
        http_resp_free(&resp);
        memset(&resp,0,sizeof resp);
        q.roots=getenv("XSTEER_CA_FILE");
        rc=http_get_prepared(&q,&resp,NULL,0,NULL,prepare,c);
    }
    int bad = rc || resp.status!=200;
    http_resp_free(&resp);
    steer_wipe(req,sizeof req);
    uint8_t *b=reply.b;
    if (bad || reply.n<38 || (memcmp(b,"XSB2",4) && memcmp(b,"XSB3",4)) || memcmp(b+4,t+70,32) ||
        b[37]>64 || reply.n < 38u+b[37]) return -1;
    size_t offset=38u+b[37];
    for (int j=0;j<b[37];j++) if (b[38+j]<32 || b[38+j]==127) return -1;
    struct xp_list list;
    unsigned index=b[36]&63, sni=0;
    if (b[3]=='3') {
        if ((index&15) || offset==reply.n) return -1;
        index=b[offset++];
        if (b[36]&32) {
            if (offset==reply.n) return -1;
            sni=b[offset++];
        }
    }
    if (b[36]&64) {
        if (reply.n-offset<2) return -1;
        size_t ca_n=(size_t)b[offset]<<8 | b[offset+1];
        offset+=2;
        if (!ca_n || ca_n>reply.n-offset || ca_n>1536 || b[offset]!=0x30) return -1;
        xs_b64_encode(c->tls_ca,b+offset,ca_n);
        memcpy(c->ca_der,b+offset,ca_n);
        c->ca_n=ca_n;
        offset+=ca_n;
    } else if (b[3]=='3' || tn>102) return -1;
    memcpy(c->trust.root,t+70,32);
    if (xp_verify(&list,b+offset,reply.n-offset,&c->trust,(uint64_t)time(NULL)) ||
        index>=list.count || !(list.node[index].modes&1)) return -1;
    struct xp_node *node=&list.node[index];

    if (tn>102) {
        unsigned i=0;
        for (; i<list.count; i++)
            if (strlen(list.node[i].name)==tn-102 && !memcmp(list.node[i].name,t+102,tn-102) &&
                !memcmp(&list.node[i].addr,t,4)) break;
        if (i==list.count) return -1;
    }
    strcpy(c->trust.expected,node->name);
    memcpy(c->label,b+38,b[37]);
    memcpy(c->nodes,b+offset,reply.n-offset);
    c->nodes_n=reply.n-offset;
    c->trust.enabled=sec->provider=sec->has_priv=1;
    c->addr=0x0a4d0002;
    c->addr_plen=24;
#if defined(STEER_NET1_PLUGIN_xsteer) || defined(STEER_XS_QUIC)
    strcpy(c->transport,(node->modes&2) ? "quic" : "tcp");
#else
    strcpy(c->transport,"auto");
#endif
    c->peer_n=1;
    struct xs_peer *pe=&c->peer[0];
    memcpy(pe->pub,node->key,32);
    if (!inet_ntop(AF_INET,&node->addr,pe->endpoint,sizeof pe->endpoint)) return -1;
    pe->endpoint_port=node->port;
    strcpy(c->tls_name,*node->name ? "@node" : pe->endpoint);
    pe->allowed_n=1;
    pe->allowed[0]=(struct xs_allowed){0x0a4d0000,0xffffff00,24};
    if (*node->name) pe->allowed[0]=(struct xs_allowed){0x0a4c0000,0xfffe0000,15};
    if (list.sni_n) {
        uint8_t hash[32];
        if (list.legacy_sni || b[3]!='3' || !(b[36]&32) || sni>=list.sni_n ||
            sc_hash(SC_SHA256,c->ca_der,c->ca_n,hash) || memcmp(hash,list.ca_hash,32)) return -1;
        strcpy(c->sni,list.sni[sni]);
        pe->allowed[0]=(struct xs_allowed){list.pool,UINT32_MAX<<(32-list.plen),list.plen};
        if (b[36]&16) {
            pe->allowed[0]=(struct xs_allowed){0,0,0};
            strcpy(c->dns[0],"1.1.1.1");
            c->dns_n=1;
        }
    } else if (b[3]=='3' && (b[36]&48)) return -1;
    if (list.serial) {
        for (unsigned j=0;j<list.count;j++) {
            const struct xp_node *v=&list.node[j];
            if (memcmp(v->key,list.main_key,32)) continue;
            if (!(v->modes&1)) return -1;
            break;
        }
    }
    return (b[36]&128) ? 1 : 0;
}
int xs_fd_bootstrap(const struct xs_fd_options *o, const char *link, const char *pin, const char *path) {
    if (!link || !path) return 1;
    struct stat st;
    if (lstat(path,&st)==0 || errno!=ENOENT) return 1;
    uint8_t *body=malloc(XS_PROFILE_PAD);
    struct xs_conf *c=calloc(1,sizeof *c);
    if (!body || !c) { free(body); free(c); return 1; }
    size_t n=0;
    int kind=xs_invite_open(link,pin,body,&n);
    struct xs_secrets sec={0};
    int rc=1;
    if (o) { c->protect=o->protect; c->protect_arg=o->arg; }
    if (kind==1) {
        int settings=request(body,n,c,&sec);
        if (!settings) rc=xs_enroll_new(c,&sec,path);
        if (settings==1) rc=xs_save_settings(c,&sec,path);
    } else if (kind==2) {
        char err[256];
        uint8_t key[32];
        struct xs_cert cert;
        if (!xs_conf_parse((char *)body,n,XS_ROLE_SPOKE,c,&sec,err,sizeof err) && c->trust.enabled &&
            !xc_x25519_public(sec.priv,key) &&
            !xs_cert_verify(&c->trust,c->trust.chain,c->trust.chain_n,key,0,XS_TUN,(uint64_t)time(NULL),&cert)) {
            int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
            if (fd>=0) {
                rc=write(fd,body,n)!=(ssize_t)n;
                if (close(fd)) rc=1;
                if (rc) unlink(path);
            }
        }
    }
    xs_conf_wipe(&sec);
    steer_wipe(body,XS_PROFILE_PAD);
    free(body);
    free(c);
    if (rc==1) fprintf(stderr,"Настройка отклонена. Проверьте приглашение, PIN и сертификат.\n");
    return rc;
}

int xs_bootstrap(const char *link, const char *path) {
    return xs_fd_bootstrap(NULL,link,getenv("XSTEER_PIN"),path);
}
