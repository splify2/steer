/* Сначала аутентифицируем оба плеча. После Ready в потоке начинается
 * сквозной IK к прежнему выходу. Адрес выхода задаёт только список CA. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/tcp.h>
#endif
#include "xsmesh.h"
#include "xscmd.h"
#include "xsquic.h"
#include "reality.h"

struct xp_stats xp_stats(int fd) {
    struct xp_stats r = {0};
#ifdef __linux__
    struct tcp_info info = {0};
    socklen_t len = sizeof(info);
    if (!getsockopt(fd,IPPROTO_TCP,TCP_INFO,&info,&len)) {
        r.rtt = info.tcpi_rtt;
        r.lost = info.tcpi_total_retrans;
        r.sent = info.tcpi_segs_out;
        return r;
    }
#endif
    struct qc_stats q;
    if (!xs_quic_stats(fd,&q)) {
        r.rtt = (uint32_t)q.rtt_us;
        r.lost = q.pkt_lost;
        r.sent = q.pkt_sent;
        if (q.rtt_us) {
            uint64_t rate=q.cwnd*8000/q.rtt_us;
            r.estimate=rate>UINT32_MAX?UINT32_MAX:(uint32_t)rate;
        }
    }
    return r;
}

static int wait_fd(int fd, short events) {
    struct pollfd f = {.fd=fd,.events=events};
    int ms=xs_stream_timeout(4000);
    return ms && poll(&f,1,ms)>0 && (f.revents&events) ? 0 : -1;
}
static int send_op(struct xs_session *s, uint8_t op, uint32_t id, const void *b, size_t n) {
    if (xs_session_send(s,op,id,b,n)) return -1;
    while (xs_stream_busy(&s->stream))
        if (wait_fd(s->stream.fd,POLLOUT) || xs_stream_flush(&s->stream)<0) return -1;
    return 0;
}
static int take_op(struct xs_session *s, uint8_t *op, uint32_t id, uint8_t **b, size_t *n) {
    uint32_t channel;
    uint64_t end=xp_us()+4000000;
    for (;;) {
        int rc=xs_session_recv(s,op,&channel,b,n);
        if (rc) return rc>0 && channel==id ? 0 : -1;
        if (xp_us()>=end || wait_fd(s->stream.fd,POLLIN)) return -1;
    }
}
static int expect(struct xs_session *s, uint8_t want, uint32_t id, size_t size) {
    uint8_t op,*b;
    size_t n;
    return take_op(s,&op,id,&b,&n) || op!=want || n!=size ? -1 : 0;
}
static int burst(struct xs_session *s, int write_data) {
    static const uint8_t block[8000];
    uint64_t end=xp_us()+4000000;
    for (unsigned i=0; i<6; i++)
        if (xp_us()>=end || (write_data ? send_op(s,XP_BURST,i,block,sizeof(block)) :
            expect(s,XP_BURST,i,sizeof(block)))) return -1;
    return 0;
}
static int request(struct xs_session *s, const uint8_t key[32], const char *name) {
    uint8_t body[32+253];
    memcpy(body,key,32);
    memcpy(body+32,name,strlen(name));
    return send_op(s,XP_RELAY,0,body,32+strlen(name)) || expect(s,XP_READY,0,0) ? -1 : 0;
}

static int connect_path(const struct xp_dial *d, const struct xp_path *p, int *dg, int *tcp) {
    char host[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET,&p->addr,host,sizeof(host))) return -1;
    if (p->transport==2) {
        struct qc_cfg q = { .host=host, .sni=d->conf->sni, .insecure=1, .port=p->port,
            .brutal_bps=d->conf->brutal_bps, .datagram_max=XS_TUN_DG_FRAME,
            .sock_mark=d->mark, .mark_required=d->required };
        return xs_quic_dial(d->conf,&q,dg,dg ? 1500 : 4000);
    }
    struct sockaddr_in a = { .sin_family=AF_INET, .sin_addr=p->addr, .sin_port=htons(p->port) };
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    if (d->conf->protect && d->conf->protect(d->conf->protect_arg,fd)) goto fail;
    int error=0, one=1;
    socklen_t len=sizeof(error);
#ifdef SO_MARK
    if ((d->mark||d->required) && setsockopt(fd,SOL_SOCKET,SO_MARK,&d->mark,sizeof(d->mark)) && d->required)
        goto fail;
#else
    if (d->required) goto fail;
#endif
#ifdef TCP_NODELAY
    setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
#else
    (void)one;
#endif
    if (connect(fd,(void *)&a,sizeof(a)) && (errno!=EINPROGRESS || wait_fd(fd,POLLOUT) ||
        getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) || error)) goto fail;
    /* После TLS приложение получает UNIX-пару. Для TCP_INFO оставляем
     * ссылку на настоящий TCP-сокет до закрытия сессии. */
    if (tcp && *d->conf->tls_name) *tcp=fcntl(fd,F_DUPFD_CLOEXEC,0);
    int stream=xs_tcp_peer(d->conf,fd,host);
    if (stream<0 && tcp && *tcp>=0) { close(*tcp); *tcp=-1; }
    return stream;
fail:
    close(fd);
    return -1;
}

int xp_dial(const struct xp_dial *d, const struct xp_path *p) {
    return xp_dial_tun(d,p,NULL,NULL);
}
int xp_dial_tun(const struct xp_dial *d, const struct xp_path *p, int *dg, int *tcp) {
    if (dg) *dg=-1;
    if (tcp) *tcp=-1;
    /* Релейное плечо передаёт поток, DATAGRAM доступен только напрямую. */
    int fd=connect_path(d,p,memcmp(p->key,d->conf->peer->pub,32) ? NULL : dg,tcp);
    if (fd<0 || !memcmp(p->key,d->conf->peer[0].pub,32)) return fd;
    struct xs_conf *cfg=malloc(sizeof(*cfg));
    struct xs_session *s=calloc(1,sizeof(*s));
    int rc=-1;
    if (cfg && s) {
        *cfg=*d->conf;
        memcpy(cfg->peer[0].pub,p->key,32);
        strcpy(cfg->trust.expected,p->name);
        if (!xs_session_start(s,fd,cfg,d->sec,0,XS_LINK,XS_TEST_PATH)) {
            rc=request(s,d->conf->peer[0].pub,d->conf->trust.expected);
            xs_session_stop(s);
        }
    }
    free(cfg);
    free(s);
    if (rc) {
        if (tcp && *tcp>=0) { close(*tcp); *tcp=-1; }
        if (dg && *dg>=0) { close(*dg); *dg=-1; }
        close(fd);
        return -1;
    }
    return fd;
}
static struct xp_quality link_quality(const uint8_t *key, int incoming, const struct xp_quality *value);

int xp_probe(const struct xp_dial *d, const struct xp_path *p, int mesh,
             const struct xp_report *r, struct xp_quality *q) {
    xs_probe_deadline=xp_us()+5000000;
    int tcp;
    int fd=xp_dial_tun(d,p,NULL,&tcp);
    if (fd<0) { xs_probe_deadline=0; return -1; }
    int rc=-1;
    struct xs_session *s=calloc(1,sizeof(*s));
    if (s && !xs_session_start(s,fd,d->conf,d->sec,0,XS_LINK,mesh?XS_MESH:XS_TEST_PATH)) {
        if (p->transport==2) xs_quic_probe_stats(fd);
        struct xp_stats before=xp_stats(tcp>=0 ? tcp : fd);
        uint8_t msg[XP_SIZE],op,*b;
        size_t n;
        struct xp_report remote;
        xp_encode(msg,r);
        uint64_t start=xp_us();
        if (send_op(s,XP_PROBE,0,msg,sizeof(msg)) || take_op(s,&op,0,&b,&n) ||
            op!=XP_REPLY || xp_decode(&remote,b,n)) goto done;
        uint64_t rtt=xp_us()-start;
        start=xp_us();
        if (burst(s,1) || expect(s,XP_DONE,0,0)) goto done;
        uint64_t up=xp_us()-start;
        up=up>rtt ? up-rtt : 1;
        start=xp_us();
        if (burst(s,0) || send_op(s,4,0,NULL,0)) goto done;
        uint64_t down=xp_us()-start;
        if (xp_us()>xs_probe_deadline) goto done;
        if (mesh && remote.rate && remote.rtt) {
            struct xp_quality heard={remote.rate,remote.rtt,remote.loss};
            link_quality(p->key,1,&heard);
        }
        q->rate=(uint32_t)(384000000/(up>down?up:down));
        q->rtt=(uint32_t)(rtt?rtt:1);
        q->loss=xp_loss(before,xp_stats(tcp>=0 ? tcp : fd));
        if (p->transport==2) {
            struct pollfd f={.fd=fd,.events=POLLIN};
            (void)poll(&f,1,xs_stream_timeout(500));
        }
        rc=0;
done:
        xs_session_stop(s);
    }
    close(fd);
    if (tcp>=0) close(tcp);
    free(s);
    xs_probe_deadline=0;
    return rc;
}

/* По одному ограниченному буферу в каждую сторону. Не читать дальше,
 * если противоположный сокет не принял предыдущую порцию. */
static void forward(int a, int b, uint64_t until) {
    uint8_t buf[2][16384];
    size_t off[2]={0}, n[2]={0};
    struct pollfd f[2]={{.fd=a},{.fd=b}};
    uint64_t seen=xp_us();
    while ((uint64_t)time(NULL)<until && xp_us()-seen<180000000) {
        for (int i=0;i<2;i++) f[i].events=(short)((n[i]?0:POLLIN)|(n[1-i]?POLLOUT:0));
        if (poll(f,2,1000)<0 && errno!=EINTR) break;
        for (int i=0;i<2;i++) {
            int j=1-i;
            if (f[i].revents&(POLLERR|POLLNVAL|POLLHUP)) return;
            if (f[i].revents&POLLOUT) {
                ssize_t k=send(f[i].fd,buf[j]+off[j],n[j],MSG_NOSIGNAL);
                if (k<0 && errno!=EAGAIN && errno!=EINTR) return;
                if (k>0) { n[j]-=(size_t)k; off[j]+=(size_t)k; }
            }
            if (f[i].revents&POLLIN) {
                ssize_t k=recv(f[i].fd,buf[i],sizeof(buf[i]),0);
                if (!k || (k<0 && errno!=EAGAIN && errno!=EINTR)) return;
                if (k>0) { n[i]=(size_t)k; off[i]=0; seen=xp_us(); }
            }
        }
    }
}
static const struct xp_node *lookup(const struct xp_list *l,const uint8_t *key) {
    for (unsigned i=0;i<l->count;i++) if (!memcmp(l->node[i].key,key,32)) return &l->node[i];
    return NULL;
}
static int admit(const uint8_t *key) {
    static struct {uint8_t key[32]; uint64_t until; unsigned count;} bucket[64];
    static pthread_mutex_t lock=PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&lock);
    uint64_t now=xp_us();
    int found=-1;
    for (int i=0;i<64;i++) {
        if (bucket[i].until<=now) found=i;
        else if (!memcmp(bucket[i].key,key,32)) {found=i; break;}
    }
    int ok=0;
    if (found>=0) {
        if (bucket[found].until<=now) {
            bucket[found].until=now+60000000;
            bucket[found].count=0;
            memcpy(bucket[found].key,key,32);
        }
        if (bucket[found].count<12) {bucket[found].count++; ok=1;}
    }
    pthread_mutex_unlock(&lock);
    return ok;
}
/* Последние оценки плеч хаб-хаб. Собственные замеры и сведения
 * соседа разделены, удалённая сводка не меняет локальный потолок. */
static pthread_mutex_t links_lock=PTHREAD_MUTEX_INITIALIZER;
static struct link_quality {
    uint8_t key[32];
    uint64_t at[2];
    struct xp_quality q[2];
} links[XP_NODES];

static struct xp_quality link_quality(const uint8_t *key, int incoming, const struct xp_quality *value) {
    pthread_mutex_lock(&links_lock);
    uint64_t now=xp_us();
    struct link_quality *slot=links;
    for (unsigned i=0;i<XP_NODES;i++) {
        struct link_quality *p=&links[i];
        if (!memcmp(p->key,key,32)) {slot=p; break;}
        if (p->at[0]+p->at[1]<slot->at[0]+slot->at[1]) slot=p;
    }
    if (memcmp(slot->key,key,32)) {
        if (!value) {
            pthread_mutex_unlock(&links_lock);
            return (struct xp_quality){0};
        }
        memset(slot,0,sizeof(*slot));
        memcpy(slot->key,key,32);
    }
    if (value && value->rate && value->rtt) {
        slot->at[incoming]=now;
        slot->q[incoming]=*value;
    }
    struct xp_quality q=slot->q[incoming];
    if (now-slot->at[incoming]>=300000000) q=(struct xp_quality){0};
    pthread_mutex_unlock(&links_lock);
    return q;
}

void xp_links(FILE *out,int comma) {
    struct link_quality snap[XP_NODES];
    pthread_mutex_lock(&links_lock);
    memcpy(snap,links,sizeof(snap));
    pthread_mutex_unlock(&links_lock);
    for (unsigned i=0;i<XP_NODES;i++) {
        char pub[XS_KEY_B64+1];
        xs_key_encode(snap[i].key,pub);
        for (int j=0;j<2;j++) {
            if (!snap[i].at[j] || xp_us()-snap[i].at[j]>=300000000) continue;
            fprintf(out,"%s\"хаб/%s/%d\":{\"rate_kbps\":%u,\"rtt_us\":%u}",
                    comma?",":"",pub,j,snap[i].q[j].rate,snap[i].q[j].rtt);
            comma=1;
        }
    }
}

void *xp_mesh_loop(void *arg) {
    const struct xp_dial *base=arg;
    uint8_t me[32],raw[XP_MAX];
    if (xc_x25519_public(base->sec->priv,me)) return NULL;
    unsigned index=0;
    for (;;) {
        sleep(60);
        struct xp_list l;
        if (!xp_load(&l,raw,base->conf) || !lookup(&l,me)) continue;
        const struct xp_node *n=&l.node[index++%l.count];
        if (!memcmp(n->key,me,32)) continue;
        struct xs_conf c=*base->conf;
        struct xp_dial d={.conf=&c,.sec=base->sec};
        struct xp_path p={.addr=n->addr,.port=n->port,.transport=(n->modes&1)?1:2};
        memcpy(c.peer[0].pub,n->key,32);
        strcpy(c.trust.expected,n->name);
        memcpy(p.key,n->key,32);
        struct xp_quality q=link_quality(n->key,0,NULL);
        struct xp_report r={.rate=q.rate,.rtt=q.rtt};
        struct xp_quality second;
        if (!xp_probe(&d,&p,1,&r,&q) && !xp_probe(&d,&p,1,&r,&second)) {
            q=xp_worst(q,second);
            link_quality(n->key,0,&q);
        }
    }
}

int xp_serve(struct xs_session *s,const struct xs_conf *c,const struct xs_secrets *sec,int nested) {
    return xp_serve_report(s,c,sec,nested,NULL);
}
int xp_serve_report(struct xs_session *s,const struct xs_conf *c,const struct xs_secrets *sec,
                    int nested,struct xp_report *peer) {
    uint8_t op,*b,me[32],list[XP_MAX];
    size_t n;
    int mesh=s->channel.mode==XS_MESH;
    struct xp_list l={0};
    if ((!mesh && s->channel.mode!=XS_TEST_PATH) || take_op(s,&op,0,&b,&n) || !admit(s->key)) return -1;
    if (mesh || op==XP_RELAY) {
        if (!xp_load(&l,list,c) || xc_x25519_public(sec->priv,me) || !lookup(&l,me) ||
            (mesh && (!lookup(&l,s->key) || !memcmp(me,s->key,32)))) return -1;
        const uint8_t *leaf=xs_leaf(&c->trust,NULL);
        const char *name=lookup(&l,me)->name;
        if (!leaf || leaf[5]!=strlen(name) || memcmp(leaf+64,name,leaf[5])) return -1;
    }
    if (mesh && strcmp(lookup(&l,s->key)->name,s->channel.peer.name)) return -1;
    if (op==XP_PROBE) {
        struct xp_report remote, local={.cap={.cpu=xp_cpu(s->tx.aead),.limit=c->link_kbps}};
        uint8_t msg[XP_SIZE];
        if (xp_decode(&remote,b,n)) return -1;
        if (peer) *peer=remote;
        if (mesh) {
            struct xp_quality heard={remote.rate,remote.rtt,remote.loss};
            if (heard.rate && heard.rtt) link_quality(s->key,1,&heard);
            struct xp_quality q=link_quality(s->key,0,NULL);
            local.rate=q.rate;
            local.rtt=q.rtt;
        }
        xp_encode(msg,&local);
        return send_op(s,XP_REPLY,0,msg,sizeof(msg)) || burst(s,0) || send_op(s,XP_DONE,0,NULL,0) ||
            burst(s,1) || expect(s,4,0,0) ? -1 : 0;
    }
    if (nested || op!=XP_RELAY || (n<32 || n>285) || !(s->channel.peer.rights&XS_TUN) ||
        !xs_leaf(&c->trust,NULL) || !(xs_leaf(&c->trust,NULL)[7]&XS_TUN)) return -1;
    const struct xp_node *to=lookup(&l,b);
    if (!to || strlen(to->name)!=n-32 || memcmp(to->name,b+32,n-32)) return -1;
    if (l.end<s->channel.until) s->channel.until=l.end;
    if (mesh) return !memcmp(me,b,32) && !send_op(s,XP_READY,0,NULL,0) ? 1 : -1;
    if (!memcmp(me,b,32)) return -1;
    struct xp_path path={.addr=to->addr,.port=to->port,.transport=(to->modes&1)?1:2};
    struct xp_dial d={.conf=c,.sec=sec};
    int fd=connect_path(&d,&path,NULL,NULL);
    if (fd<0) return -1;
    struct xs_conf *cfg=malloc(sizeof(*cfg));
    struct xs_session *out=calloc(1,sizeof(*out));
    int rc=-1;
    if (cfg && out) {
        *cfg=*c;
        memcpy(cfg->peer[0].pub,to->key,32);
        strcpy(cfg->trust.expected,to->name);
        if (!xs_session_start(out,fd,cfg,sec,0,XS_LINK,XS_MESH)) {
            if (!request(out,to->key,to->name) && !send_op(s,XP_READY,0,NULL,0)) {
                if (out->channel.until<s->channel.until) s->channel.until=out->channel.until;
                forward(s->stream.fd,fd,s->channel.until);
                rc=0;
            }
            xs_session_stop(out);
        }
    }
    free(out);
    free(cfg);
    close(fd);
    return rc;
}

void xp_status(FILE *f,const struct xp_report *r,struct xp_cap remote) {
    char text[512];
    xp_describe(text,sizeof(text),r,remote);
    fprintf(f,"\"xlink\":{\"class\":%u,\"confidence\":%u,\"shelf_kbps\":%u,"
        "\"rate_kbps\":%u,\"rtt_us\":%u,\"loss_permille\":%u,\"bottleneck_kbps\":%u,"
        "\"cpu\":%u,\"uplink\":%u,\"limit\":%u,\"busy\":%u,"
        "\"peer_cpu\":%u,\"peer_uplink\":%u,\"peer_limit\":%u,\"peer_busy\":%u,"
        "\"action\":%u,\"probe_kbps\":%u,\"entry\":\"%u.%u.%u.%u:%u\",\"summary\":\"%s\",\"switch\":",
        r->kind,r->confidence,r->shelf,r->rate,r->rtt,r->loss,r->bottleneck,
        r->cap.cpu,r->cap.uplink,r->cap.limit,r->cap.busy,remote.cpu,remote.uplink,remote.limit,remote.busy,
        r->action,r->result,r->ip>>24,(r->ip>>16)&255,(r->ip>>8)&255,r->ip&255,r->port,text);
    xp_switch_json(f,&r->last);
    fputc('}',f);
}
void xp_reply(struct xs_session *s,const struct xs_conf *c,struct xp_meter *m,struct xp_report *peer,uint32_t id) {
    uint64_t now=xp_us()/1000;
    if ((m->started && now<m->at+1000) || xs_stream_busy(&s->stream)) {
        if (peer->kind==XP_CONGESTION) peer->kind=peer->confidence=0;
        return;
    }
    struct xp_report r={0};
    xp_measure(m,&r,now,peer->received,s->stream.rx_off,xp_stats(s->stream.fd));
    /* RTT отчёта включает оба плеча реле. На сокете виден только сосед. */
    r.rtt=peer->rtt;
    r.cap.cpu=xp_cpu(s->tx.aead);
    r.cap.limit=c->link_kbps;
    xp_capacity(NULL,&r.cap,(unsigned)(s->peer*XS_CONNS_MAX+s->conn_id),m->outgoing,r.rate,now);
    m->local=r.cap;
    /* Обе стороны видят потери. В ответе передаём только свои,
     * чтобы сведения о старом повторе не ходили по кругу. */
    uint32_t loss=r.loss;
    if (r.loss<peer->loss) r.loss=peer->loss;
    xp_classify(&m->detector,&r,peer->cap,now);
    if (r.kind==XP_CONGESTION || peer->kind==XP_CONGESTION) {
        peer->kind=r.kind;
        peer->confidence=r.confidence;
        peer->shelf=r.shelf;
    }
    r.loss=loss;
    uint8_t msg[XP_SIZE+XP_UPDATE_MAX];
    xp_encode(msg,&r);
    struct xp_list l;
    size_t n=id%15==1?xp_load(&l,msg+XP_SIZE,c):0;
    /* XSQ2 индексируется по исходному подписанному XSN2, до отзыва ключей. */
    if (n && !memcmp(msg+XP_SIZE,"XSN2",4)) {
        size_t count=(n-84)/48;
        uint8_t *b=msg+XP_SIZE;
        memmove(b+6,b,n);
        memcpy(b,"XSQ2",4);
        b[4]=(uint8_t)(n>>8);
        b[5]=(uint8_t)n;
        n+=6;
        for (size_t i=0;i<count;i++) {
            const uint8_t *key=b+26+48*i;
            struct xp_quality q=link_quality(key,0,NULL);
            if (!q.rate || !q.rtt) q=link_quality(key,1,NULL);
            uint32_t pair[]={htonl(q.rate),htonl(q.rtt)};
            memcpy(b+n,pair,8);
            n+=8;
        }
    }
    if (n>8000) {
        size_t off=((id-1)/15) % ((n+7999)/8000) * 8000;
        size_t chunk=n-off<8000?n-off:8000;
        size_t width=n>65535 ? 4 : 2;
        uint8_t *part=msg+XP_SIZE;
        memmove(part+4+width*2,part+off,chunk);
        memcpy(part,width==4 ? "XSF5" : "XSF3",4);
        for (size_t j=0;j<width;j++) {
            part[3+width-j]=(uint8_t)(n>>(8*j));
            part[3+width*2-j]=(uint8_t)(off>>(8*j));
        }
        n=4+2*width+chunk;
    }
    if (xs_session_send(s,XP_REPLY,id,msg,n+XP_SIZE)) s->stream.dead=1;
}

int cmd_xsteer_probe(const char *file) {
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    if (xs_conf_load(file,XS_ROLE_SPOKE,&c,&sec,err,sizeof(err))) {
        fprintf(stderr,"%s\n",err);
        return 2;
    }
    const struct xs_peer *a=&c.peer[0];
    struct xp_path p={.port=(uint16_t)a->endpoint_port};
    struct xp_dial d={.conf=&c,.sec=&sec};
    struct xp_report r={.cap={.limit=c.link_kbps}};
    int ok=0;
    if (c.trust.enabled && xs_path_allowed(&c.trust) && inet_pton(AF_INET,a->endpoint,&p.addr)==1) {
        memcpy(p.key,a->pub,32);
        for (int i=1;i<=2;i++) {
            if ((c.node_modes && !(c.node_modes&i)) || (i==1 && !strcmp(c.transport,"quic")) || (i==2 && !strcmp(c.transport,"tcp"))) continue;
            p.transport=(uint8_t)i;
            struct xp_quality q;
            if (xp_probe(&d,&p,0,&r,&q)) continue;
            printf("%s %.2f Мбит/с, RTT %.2f мс\n",i==1?"TCP":"QUIC",q.rate/1000.,q.rtt/1000.);
            ok=1;
        }
    }
    xs_conf_wipe(&sec);
    if (!ok) fprintf(stderr,"нет ответа на пробу xlink, проверьте доступность и право xlink\n");
    return !ok;
}

int xp_same_path(const struct xp_path *a,const struct xp_path *b) {
    return a->addr.s_addr==b->addr.s_addr && a->port==b->port && a->transport==b->transport &&
           !memcmp(a->key,b->key,32);
}

static int mode_allowed(const struct xs_conf *c,unsigned tr) {
    return tr==1 ? strcmp(c->transport,"quic")!=0 : tr==2 && strcmp(c->transport,"tcp")!=0;
}

/* Адрес работающего XSN5 может измениться в новом каталоге без
 * отзыва ключа. Для нового набора нужна уже точная пара IP и порта. */
int xp_allowed(const struct xs_conf *c,const struct xp_list *list,const struct xp_path *home,
               const struct xp_path *p,int live) {
    uint64_t wall=(uint64_t)time(NULL);
    if (!mode_allowed(c,p->transport) || xs_revoked(&c->trust,p->key,wall)) return 0;
    int direct=!memcmp(p->key,home->key,32) && p->addr.s_addr==home->addr.s_addr && p->port==home->port;
    if (!direct && (c->fixed_endpoint || c->pinned || !xs_path_allowed(&c->trust))) return 0;
    if (!live && (!direct || list->serial) && (wall<list->start || wall>=list->end)) return 0;
    for (unsigned i=0;i<list->count;i++) {
        const struct xp_node *v=list->node+i;
        if (memcmp(p->key,v->key,32) || strcmp(p->name,v->name)) continue;
        if ((!live || !list->serial) && (p->addr.s_addr!=v->addr.s_addr || p->port!=v->port)) continue;
        if (*c->country && strcmp(c->country,v->country)) continue;
        if (!live && !direct && v->load==100 && memcmp(v->key,home->key,32)) continue;
        return (v->modes&p->transport)!=0;
    }
    /* В XSN2 могут быть только соседние входы. Если сам пир перечислен,
     * маска конкретной пары адреса и порта проверяется выше. */
    return direct && !list->serial && !*list->zone && (!c->node_modes || (c->node_modes&p->transport));
}

unsigned xp_alternatives(const struct xs_conf *c,const struct xp_list *list,const struct xp_path *home,
                         const struct xp_path *current,unsigned round,uint32_t demand,struct xp_path paths[3]) {
    unsigned count=0;
    for (int i=0;current && i<2;i++) {
        struct xp_path p=*home;
        if (i) p.transport=(uint8_t)(3-p.transport);
        if (!xp_same_path(&p,current) && xp_allowed(c,list,home,&p,0)) paths[count++]=p;
    }
    uint64_t now=(uint64_t)time(NULL);
    if (c->fixed_endpoint || c->pinned || list->end<=now || list->start>now || !xs_path_allowed(&c->trust)) return count;
    unsigned order[XP_NODES];
    uint64_t rank[XP_NODES];
    for (unsigned i=0;i<list->count;i++) {
        const struct xp_node *n=list->node+i;
        unsigned k=i;
        rank[i]=xp_cost((struct xp_quality){n->rate,n->rtt,0},demand);
        while (k && rank[order[k-1]]>rank[i]) { order[k]=order[k-1]; k--; }
        order[k]=i;
    }
    /* Сначала разные входы, затем второй транспорт того же входа.
     * Сдвиг списка не меняет приоритет прямого пути. */
    struct { unsigned node; uint8_t transport; } pool[XP_NODES*2];
    unsigned total=0;
    for (unsigned k=0;k<2;k++) {
        for (unsigned i=0;i<list->count;i++) {
            const struct xp_node *n=list->node+order[i];
            if (n->addr.s_addr==home->addr.s_addr && n->port==home->port) continue;
            uint8_t first=(n->modes&home->transport) ? home->transport : (uint8_t)(3-home->transport);
            uint8_t tr=k ? (uint8_t)(3-first) : first;
            if (!(n->modes&tr) || !mode_allowed(c,tr) || (*c->country && strcmp(c->country,n->country)) ||
                (n->load==100 && memcmp(n->key,home->key,32)) ||
                (current && n->addr.s_addr==current->addr.s_addr && n->port==current->port && tr==current->transport)) continue;
            pool[total].node=order[i];
            pool[total++].transport=tr;
        }
    }
    for (unsigned i=0;i<total && count<3;i++) {
        unsigned j=(round+i)%total;
        const struct xp_node *n=list->node+pool[j].node;
        struct xp_path p={.addr=n->addr,.port=n->port,.transport=pool[j].transport};
        memcpy(p.key,n->key,32);
        strcpy(p.name,n->name);
        if (xp_allowed(c,list,home,&p,0)) paths[count++]=p;
    }
    return count;
}
