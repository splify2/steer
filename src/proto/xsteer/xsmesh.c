/* Сначала аутентифицируем оба плеча. После Ready в потоке начинается
 * сквозной IK к прежнему выходу. Адрес выхода задаёт только список CA. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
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
    return poll(&f,1,4000)>0 && (f.revents&events) ? 0 : -1;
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
static int request(struct xs_session *s, const uint8_t key[32],const char *name) {
    uint8_t req[32+253];
    memcpy(req,key,32);
    memcpy(req+32,name,strlen(name));
    return send_op(s,XP_RELAY,0,req,32+strlen(name)) || expect(s,XP_READY,0,0) ? -1 : 0;
}

static int connect_path(const struct xp_dial *d, const struct xp_path *p) {
    if (p->transport==2) {
        char host[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET,&p->addr,host,sizeof(host))) return -1;
        struct qc_cfg q = { .host=host, .sni=d->conf->sni, .insecure=1, .port=p->port,
            .brutal_bps=d->conf->brutal_bps, .sock_mark=d->mark, .mark_required=d->required };
        return xs_quic_connect(&q,NULL);
    }
    struct sockaddr_in a = { .sin_family=AF_INET, .sin_addr=p->addr, .sin_port=htons(p->port) };
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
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
    return fd;
fail:
    close(fd);
    return -1;
}

static int xp_entry(struct xs_conf *c,const struct xp_path *p,const struct xp_list *l) {
    uint64_t now=(uint64_t)time(NULL);
    if (!l || now<l->start || now>=l->end) return -1;
    for (unsigned i=0;i<l->count;i++) {
        const struct xp_node *v=&l->node[i];
        if (!memcmp(v->key,p->key,32) && v->port==p->port && v->addr.s_addr==p->addr.s_addr &&
            (p->transport&v->modes)) {
            strcpy(c->trust.expected,v->name);
            c->trust.names_until=l->end;
            return 0;
        }
    }
    return -1;
}
int xp_dial(const struct xp_dial *d, const struct xp_path *p) {
    int fd=connect_path(d,p);
    if (fd<0 || !memcmp(p->key,d->conf->peer[0].pub,32)) return fd;
    struct xs_conf *cfg=malloc(sizeof(*cfg));
    struct xs_session *s=calloc(1,sizeof(*s));
    int rc=-1;
    if (cfg && s) {
        *cfg=*d->conf;
        memcpy(cfg->peer[0].pub,p->key,32);
        if ((d->directory || cfg->nodes_n) && xp_entry(cfg,p,d->directory)) { free(cfg); free(s); close(fd); return -1; }
        if (!xs_session_start(s,fd,cfg,d->sec,0,XS_LINK,XS_TEST_PATH)) {
            rc=request(s,d->conf->peer[0].pub,d->conf->trust.expected);
            xs_session_stop(s);
        }
    }
    free(cfg);
    free(s);
    if (rc) { close(fd); return -1; }
    return fd;
}
static struct xp_quality link_quality(const uint8_t *key, int incoming, const struct xp_quality *value);

int xp_probe(const struct xp_dial *d, const struct xp_path *p, int mesh,
             const struct xp_report *r, struct xp_quality *q) {
    int fd=xp_dial(d,p);
    if (fd<0) return -1;
    int rc=-1;
    struct xs_session *s=calloc(1,sizeof(*s));
    if (s && !xs_session_start(s,fd,d->conf,d->sec,0,XS_LINK,mesh?XS_MESH:XS_TEST_PATH)) {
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
        if (mesh && remote.rate && remote.rtt) {
            struct xp_quality heard={remote.rate,remote.rtt};
            link_quality(p->key,1,&heard);
        }
        q->rate=(uint32_t)(384000000/(up>down?up:down));
        q->rtt=(uint32_t)(rtt?rtt:1);
        if (p->transport==2) {
            struct pollfd f={.fd=fd,.events=POLLIN};
            (void)poll(&f,1,500);
        }
        rc=0;
done:
        xs_session_stop(s);
    }
    close(fd);
    free(s);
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
    if (value) {
        slot->at[incoming]=now;
        slot->q[incoming]=*value;
    }
    struct xp_quality q=slot->q[incoming];
    if (now-slot->at[incoming]>600000000) q=(struct xp_quality){0};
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
            if (!snap[i].at[j] || xp_us()-snap[i].at[j]>600000000) continue;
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
    struct xp_list *l=malloc(sizeof(*l));
    struct xs_conf *c=malloc(sizeof(*c));
    if (!l || !c) { free(l); free(c); return NULL; }
    unsigned index=0;
    for (;;) {
        sleep(60);
        if (!xp_load(l,raw,base->conf) || !lookup(l,me)) continue;
        const struct xp_node *n=&l->node[index++%l->count];
        if (!memcmp(n->key,me,32)) continue;
        *c=*base->conf;
        struct xp_dial d={.conf=c,.sec=base->sec};
        struct xp_path p={.addr=n->addr,.port=n->port,.transport=(n->modes&1)?1:2};
        memcpy(c->peer[0].pub,n->key,32);
        strcpy(c->trust.expected,n->name);
        c->trust.names_until=l->end;
        memcpy(p.key,n->key,32);
        struct xp_quality q=link_quality(n->key,0,NULL);
        struct xp_report r={.rate=q.rate,.rtt=q.rtt};
        if (!xp_probe(&d,&p,1,&r,&q)) link_quality(n->key,0,&q);
    }
}

static int serve_path(struct xp_list *l,struct xs_session *s,const struct xs_conf *c,const struct xs_secrets *sec,int nested) {
    uint8_t op,*b,me[32],list[XP_MAX];
    size_t n;
    int mesh=s->channel.mode==XS_MESH;
    if ((!mesh && s->channel.mode!=XS_TEST_PATH) || take_op(s,&op,0,&b,&n) || !admit(s->key)) return -1;
    if (mesh || op==XP_RELAY) {
        if (!xp_load(l,list,c) || xc_x25519_public(sec->priv,me) || !lookup(l,me) ||
            (mesh && (!lookup(l,s->key) || strcmp(lookup(l,s->key)->name,s->channel.peer.name) || !memcmp(me,s->key,32)))) return -1;
    }
    if (op==XP_PROBE) {
        struct xp_report remote, local={.cap={.cpu=xp_cpu(s->tx.aead),.limit=c->link_kbps}};
        uint8_t msg[XP_SIZE];
        if (xp_decode(&remote,b,n)) return -1;
        if (mesh) {
            struct xp_quality heard={remote.rate,remote.rtt};
            if (heard.rate && heard.rtt) link_quality(s->key,1,&heard);
            struct xp_quality q=link_quality(s->key,0,NULL);
            local.rate=q.rate;
            local.rtt=q.rtt;
        }
        xp_encode(msg,&local);
        return send_op(s,XP_REPLY,0,msg,sizeof(msg)) || burst(s,0) || send_op(s,XP_DONE,0,NULL,0) ||
            burst(s,1) || expect(s,4,0,0) ? -1 : 0;
    }
    if (nested || op!=XP_RELAY || n<32 || !(s->channel.peer.rights&XS_TUN) ||
        !xs_leaf(&c->trust) || !(xs_leaf(&c->trust)[7]&XS_TUN)) return -1;
    const struct xp_node *to=lookup(l,b);
    if (!to || n!=32+strlen(to->name) || memcmp(b+32,to->name,n-32)) return -1;
    if (l->end<s->channel.until) s->channel.until=l->end;
    if (mesh) return !memcmp(me,b,32) && !send_op(s,XP_READY,0,NULL,0) ? 1 : -1;
    if (!memcmp(me,b,32)) return -1;
    struct xp_path path={.addr=to->addr,.port=to->port,.transport=(to->modes&1)?1:2};
    struct xp_dial d={.conf=c,.sec=sec};
    int fd=connect_path(&d,&path);
    if (fd<0) return -1;
    struct xs_conf *cfg=malloc(sizeof(*cfg));
    struct xs_session *out=calloc(1,sizeof(*out));
    int rc=-1;
    if (cfg && out) {
        *cfg=*c;
        memcpy(cfg->peer[0].pub,to->key,32);
        strcpy(cfg->trust.expected,to->name);
        cfg->trust.names_until=l->end;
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

int xp_serve(struct xs_session *s,const struct xs_conf *c,const struct xs_secrets *sec,int nested) {
    struct xp_list *l=malloc(sizeof(*l));
    if (!l) return -1;
    int rc=serve_path(l,s,c,sec,nested);
    free(l);
    return rc;
}

void xp_status(FILE *f,const struct xp_report *r,struct xp_cap remote) {
    char text[512];
    xp_describe(text,sizeof(text),r,remote);
    fprintf(f,"\"xlink\":{\"class\":%u,\"confidence\":%u,\"shelf_kbps\":%u,"
        "\"rate_kbps\":%u,\"rtt_us\":%u,\"loss_permille\":%u,\"bottleneck_kbps\":%u,"
        "\"cpu\":%u,\"uplink\":%u,\"limit\":%u,\"busy\":%u,"
        "\"peer_cpu\":%u,\"peer_uplink\":%u,\"peer_limit\":%u,\"peer_busy\":%u,"
        "\"action\":%u,\"probe_kbps\":%u,\"entry\":\"%u.%u.%u.%u:%u\",\"summary\":\"%s\"}",
        r->kind,r->confidence,r->shelf,r->rate,r->rtt,r->loss,r->bottleneck,
        r->cap.cpu,r->cap.uplink,r->cap.limit,r->cap.busy,remote.cpu,remote.uplink,remote.limit,remote.busy,
        r->action,r->result,r->ip>>24,(r->ip>>16)&255,(r->ip>>8)&255,r->ip&255,r->port,text);
}
void xp_reply(struct xs_session *s,const struct xs_conf *c,struct xp_meter *m,struct xp_report *peer,uint32_t id) {
    uint64_t now=xp_us()/1000;
    if ((m->at && now<m->at+1000) || xs_stream_busy(&s->stream)) return;
    struct xp_report r={0};
    xp_measure(m,&r,now,peer->received,s->stream.rx_off,xp_stats(s->stream.fd));
    r.cap.cpu=xp_cpu(s->tx.aead);
    r.cap.limit=c->link_kbps;
    xp_capacity(&r.cap,(unsigned)(s->peer*XS_CONNS_MAX+s->conn_id),m->outgoing,now);
    m->local=r.cap;
    /* Обе стороны видят потери. В ответе передаём только свои,
     * чтобы сведения о старом повторе не ходили по кругу. */
    uint32_t loss=r.loss;
    if (r.loss<peer->loss) r.loss=peer->loss;
    xp_classify(&m->detector,&r,peer->cap);
    r.loss=loss;
    uint8_t msg[XP_SIZE+XP_UPDATE_MAX];
    xp_encode(msg,&r);
    unsigned seq=(id-1)%15;
    struct xp_list *l=seq<5?malloc(sizeof(*l)):NULL;
    size_t n=l?xp_load(l,msg+XP_SIZE,c):0;
    free(l);
    if (n>8000 && seq*8000<n) {
        size_t off=seq*8000, len=n-off<8000?n-off:8000;
        uint8_t *b=msg+XP_SIZE;
        memmove(b+8,b+off,len);
        memcpy(b,"XSF3",4);
        b[4]=(uint8_t)(n>>8); b[5]=(uint8_t)n;
        b[6]=(uint8_t)(off>>8); b[7]=(uint8_t)off;
        n=len+8;
    } else if (seq) n=0;
    if (n && !seq && n<=6800 && !memcmp(msg+XP_SIZE,"XSN2",4)) {
        uint8_t *b=msg+XP_SIZE;
        memmove(b+6,b,n);
        memcpy(b,"XSQ2",4);
        b[4]=(uint8_t)(n>>8);
        b[5]=(uint8_t)n;
        size_t count=(n-84)/48;
        for (size_t i=0;i<count;i++) {
            const uint8_t *key=b+6+20+i*48;
            struct xp_quality q=link_quality(key,0,NULL);
            if (!q.rate) q=link_quality(key,1,NULL);
            uint32_t quality[2]={htonl(q.rate),htonl(q.rtt)};
            memcpy(b+6+n+i*8,quality,8);
        }
        n+=6+count*8;
    }

    if (xs_session_send(s,XP_REPLY,id,msg,n+XP_SIZE)) s->stream.dead=1;
}
