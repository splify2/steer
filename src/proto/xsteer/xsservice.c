/* Службы провайдера работают вне маршрутизатора. Имя объекта на диске
 * выводится только из 32 байт ключа или хеша и фиксированного суффикса. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <time.h>
#include <unistd.h>
#include "xsservice.h"
#include "xsfd.h"
#include "xsrate.h"
#include "xspath.h"
#include "xslink.h"
#include "xsquic.h"
#include "xscmd.h"
#include "scrypto.h"
#include "reality.h"
#include "wipe.h"

#define FILE_LIMIT (1u << 30)

static int wait_io(struct xs_session *s, short events) {
    struct pollfd f = { .fd = s->stream.fd, .events = events };
    return poll(&f, 1, 5000) > 0 && (f.revents & events) ? 0 : -1;
}

static int emit(struct xs_session *s, uint8_t op, uint32_t id, const void *p, size_t n) {
    if (xs_session_send(s, op, id, p, n)) return -1;
    while (xs_stream_busy(&s->stream))
        if (wait_io(s, POLLOUT) || xs_stream_flush(&s->stream) < 0) return -1;
    return 0;
}

static int read_frame(struct xs_session *s, uint8_t *op, uint32_t *id, uint8_t **b, size_t *n) {
    for (;;) {
        int rc = xs_session_recv(s, op, id, b, n);
        if (rc) return rc == 1 ? 0 : -1;
        if (wait_io(s, POLLIN)) return -1;
    }
}

static int file_name(char *path, const char *dir, const uint8_t *id, const char *suffix) {
    char hex[65];
    for (int j = 0; j < 32; j++) snprintf(hex + 2*j, 3, "%02x", id[j]);
    int n = snprintf(path, PATH_MAX, "%s/%s.%s", dir, hex, suffix);
    return n >= 0 && n < PATH_MAX ? 0 : -1;
}

static int pending(const char *dir, const uint8_t key[32]) {
    char path[PATH_MAX], pub[XS_KEY_B64 + 2];
    if (file_name(path, dir, key, "request")) return -1;
    if (!access(path, F_OK)) return 0;
    DIR *d = opendir(dir);
    if (!d) return -1;
    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(d)))
        if (strlen(entry->d_name) == 72 && !strcmp(entry->d_name + 64, ".request")) count++;
    closedir(d);
    if (count >= 256) return -1;
    int fd = open(path, O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    xs_key_encode(key, pub);
    pub[XS_KEY_B64] = '\n';
    ssize_t n = write(fd, pub, XS_KEY_B64 + 1);
    close(fd);
    return n == XS_KEY_B64 + 1 ? 0 : -1;
}

static int serve_request(struct xs_session *s, const char *dir, uint32_t id,
                         const uint8_t *body, size_t n) {
    char path[PATH_MAX];
    uint8_t buf[8168];
    if (s->channel.mask == XS_LINK) {
        if (s->channel.mode != 1 || id || n || file_name(path, dir, s->key, "approved")) return -1;
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) {
            if (errno != ENOENT) return -1;
            static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
            pthread_mutex_lock(&lock);
            int rc = pending(dir, s->key);
            pthread_mutex_unlock(&lock);
            return rc ? -1 : emit(s, 2, id, NULL, 0);
        }
        struct stat st;
        ssize_t k = !fstat(fd, &st) && S_ISREG(st.st_mode) ? read(fd, buf, XS_CHAIN_MAX+32) : -1;
        close(fd);
        return k > 0 && k < XS_CHAIN_MAX+32 ? emit(s, 3, id, buf, (size_t)k) : -1;
    }
    if (s->channel.mask != XS_DOWN || n != 40 || file_name(path, dir, body, "pub")) return -1;
    uint64_t off = 0;
    for (int j = 32; j < 40; j++) off = (off << 8) | body[j];
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -1;
    struct stat st;
    int rc = -1;
    if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_size <= FILE_LIMIT &&
        off <= (uint64_t)st.st_size && lseek(fd, (off_t)off, SEEK_SET) >= 0) {
        time_t until = time(NULL) + 120;
        while (off < (uint64_t)st.st_size && time(NULL) < until) {
            ssize_t k = read(fd, buf, sizeof(buf));
            if (k <= 0 || off + (size_t)k > (uint64_t)st.st_size || emit(s, 2, id, buf, (size_t)k)) break;
            off += (size_t)k;
        }
        if (off == (uint64_t)st.st_size) rc = emit(s, 3, id, NULL, 0);
    }
    close(fd);
    return rc;
}

int xs_service_serve(struct xs_session *s, const struct xs_conf *c) {
    uint8_t op, *p;
    uint32_t id, ack;
    size_t n;
    if (!*c->service_dir || read_frame(s, &op, &id, &p, &n)) return -1;
    if (s->channel.mask == XS_LINK && !s->channel.mode) {
        if (op != 5 || id || n || c->trust.revoked_n > 64 ||
            emit(s, 6, 0, c->trust.revoked, c->trust.revoked_n * 32)) return -1;
    } else if (op != 1 || serve_request(s, c->service_dir, id, p, n)) return -1;
    if (read_frame(s, &op, &ack, &p, &n)) return -1;
    return op == 4 && id == ack && !n ? 0 : -1;
}

static int save_profile(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec, const char *out);

static int revocations(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec, const char *out) {
    uint8_t op, *p;
    uint32_t id;
    size_t n;
    if (emit(s, 5, 0, NULL, 0) || read_frame(s, &op, &id, &p, &n) ||
        op != 6 || id || n % 32 || n > sizeof(c->trust.revoked)) return -1;
    struct xs_trust t = c->trust;
    for (size_t j = 0; j < n; j += 32) {
        size_t k = 0;
        while (k < t.revoked_n && memcmp(t.revoked[k], p + j, 32)) k++;
        if (k < t.revoked_n) continue;
        if (t.revoked_n == 64) return -1;
        memcpy(t.revoked[t.revoked_n++], p + j, 32);
    }
    c->trust = t;
    return save_profile(s, c, sec, out);
}

static int enroll(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec, const char *out) {
    uint8_t op, *p, key[32];
    size_t n;
    uint32_t id;
    if (xc_x25519_public(sec->priv, key) || emit(s, 1, 0, NULL, 0) ||
        read_frame(s, &op, &id, &p, &n) || id) return -1;
    if (op == 2 && !n) {
        fprintf(stderr, "заявка ожидает одобрения на хабе\n");
        emit(s, 4, 0, NULL, 0);
        return 2;
    }
    if (op != 3 || n < 2) return -1;
    size_t len = ((size_t)p[0] << 8) | p[1];
    struct xs_cert cert;
    if (len + 2 >= n || n - len - 2 > 18 || memchr(p + 2 + len, 0, n - len - 2) ||
        xs_cert_verify(&c->trust, p + 2, len, key, 0, XS_TUN, (uint64_t)time(NULL), &cert)) return -1;
    char address[20] = {0};
    memcpy(address, p + len + 2, n - len - 2);
    char *slash = strchr(address, '/');
    if (!slash) return -1;
    *slash++ = 0;
    struct in_addr ip;
    if (inet_pton(AF_INET, address, &ip) != 1 || !*slash || strlen(slash) > 2 ||
        strspn(slash, "0123456789") != strlen(slash) || atoi(slash) > 32) return -1;
    c->addr = ntohl(ip.s_addr);
    c->addr_plen = atoi(slash);
    memcpy(c->trust.chain, p + 2, len);
    c->trust.chain_n = len;
    return save_profile(s, c, sec, out);
}

static int save_profile(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec, const char *out) {
    char buf[XS_CONF_MAX+1], err[256];
    int rc = xs_conf_render(c, sec, buf, sizeof(buf), err, sizeof(err));
    if (!rc) {
        int fd = open(out, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
        if (fd < 0) rc = -1;
        else {
            if (write(fd, buf, strlen(buf)) != (ssize_t)strlen(buf)) rc = -1;
            if (close(fd)) rc = -1;
            if (rc) unlink(out);
        }
    }
    steer_wipe(buf, sizeof(buf));
    if (!rc && s) emit(s, 4, 0, NULL, 0);
    return rc;
}

static int download(struct xs_session *s, const char *digest, const char *output) {
    uint8_t req[40] = {0}, hash[32], buf[8192];
    if (strlen(digest) != 64 || strspn(digest, "0123456789abcdefABCDEF") != 64) return -1;
    for (size_t j = 0; j < 32; j++)
        if (sscanf(digest + j*2, "%2hhx", req + j) != 1) return -1;
    char part[PATH_MAX];
    if (snprintf(part, sizeof(part), "%s.part", output) >= (int)sizeof(part)) return -1;
    int fd = open(part, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat info;
    struct sc_hash_ctx h;
    int rc = -1;
    if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
        info.st_size > FILE_LIMIT || sc_hash_init(&h, SC_SHA256)) goto done;
    uint64_t off = 0;
    while (off < (uint64_t)info.st_size) {
        ssize_t k = read(fd, buf, sizeof(buf));
        if (k <= 0 || sc_hash_update(&h, buf, (size_t)k)) goto failed;
        off += (size_t)k;
    }
    for (int j = 0; j < 8; j++) req[39-j] = (uint8_t)(off >> (8*j));
    if (emit(s, 1, 1, req, sizeof(req))) goto failed;
    for (;;) {
        uint8_t op, *p;
        uint32_t id;
        size_t n;
        if (read_frame(s, &op, &id, &p, &n) || id != 1) goto failed;
        if (op == 3 && !n) break;
        if (op != 2 || !n || off + n > FILE_LIMIT || sc_hash_update(&h, p, n) ||
            write(fd, p, n) != (ssize_t)n) goto failed;
        off += n;
    }
    if (!sc_hash_final(&h, hash) && !memcmp(req, hash, 32) && !fsync(fd) &&
        !link(part, output) && !unlink(part)) {
        emit(s, 4, 1, NULL, 0);
        rc = 0;
    }
failed:
    sc_hash_free(&h);
done:
    close(fd);
    return rc;
}

int xs_service_client(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec,
                      const char *digest, const char *output) {
    int rc = digest ? download(s, digest, output) :
             s->channel.mode ? enroll(s, c, sec, output) : revocations(s, c, sec, output);
    /* Даём подтверждению уйти до закрытия несущего соединения QUIC. */
    if (rc >= 0) wait_io(s, POLLIN);
    return rc;
}

/* Принимаем один стандартный вопрос IN. До проверки имени и границ
 * запись не покидает обработчик службы. */
static size_t dns_question(const uint8_t *q, size_t n) {
    if (n < 17 || n > 4096 || (q[2] & 0xf8) || q[4] || q[5] != 1 ||
        q[6] || q[7] || q[8] || q[9]) return 0;
    for (size_t i = 12; i < n && i < 267;) {
        unsigned len = q[i++];
        if (len > 63) return 0;
        if (!len) {
            if (n - i < 4 || q[i+2] || q[i+3] != 1 || ((q[i] << 8) | q[i+1]) >= 251) return 0;
            return i + 4;
        }
        i += len;
    }
    return 0;
}

static int dns_answer(const uint8_t *q, size_t n, const uint8_t *r, size_t rn) {
    size_t end = dns_question(q, n);
    return end && rn >= end && rn <= 4096 && (r[2] & 0xf8) == 0x80 &&
           !memcmp(q, r, 2) && !memcmp(q + 4, r + 4, 2) && !memcmp(q + 12, r + 12, end - 12);
}

static int loop_socket(int port, int server) {
    if (port < 1 || port > 65535) return -1;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
                             .sin_port = htons((uint16_t)port) };
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (server ? bind(fd, (void *)&a, sizeof(a)) : connect(fd, (void *)&a, sizeof(a))) {
        close(fd);
        return -1;
    }
    return fd;
}

static size_t dns_rr(uint8_t *b, size_t n, unsigned type, unsigned ttl, const uint8_t *ip, size_t len) {
    static const uint8_t zero[16];
    if (!memcmp(ip,zero,len)) return n;
    uint8_t rr[]={0xc0,12,0,(uint8_t)type,0,1,0,0,0,(uint8_t)ttl,0,(uint8_t)len};
    b[7]++;
    memcpy(b+n,rr,sizeof(rr));
    memcpy(b+n+sizeof(rr),ip,len);
    return n+sizeof(rr)+len;
}

/* Любой запрос xst остаётся на хабе, в том числе при ошибке каталога. */
static size_t dns_internal(const struct xs_conf *c, const uint8_t *q, size_t end, uint8_t *b) {
    char name[256];
    size_t off=0, last=0;
    for (size_t i=12; q[i];) {
        size_t len=q[i++];
        if (off) name[off++]='.';
        last=off;
        for (size_t j=0; j<len; j++) {
            uint8_t ch=q[i++];
            name[off++]=(char)(ch=='.' || !ch ? '?' : (ch>='A' && ch<='Z' ? ch+32 : ch));
        }
    }
    name[off]=0;
    if (strcmp(name+last,"xst")) return 0;
    memcpy(b,q,end);
    b[2]=(uint8_t)(0x84|(q[2]&1));
    b[3]=2;
    memset(b+6,0,6);
    struct xp_list *l=malloc(sizeof(*l));
    uint8_t *raw=malloc(XP_MAX);
    size_t n=end;
    uint64_t now=(uint64_t)time(NULL);
    if (l && raw && xp_load(l,raw,c) && now<l->end) {
        b[3]=3;
        unsigned ttl=l->end-now<60 ? (unsigned)(l->end-now) : 60;
        for (unsigned i=0; i<l->count; i++) {
            struct xp_node *v=l->node+i;
            if (strcmp(v->name,name)) continue;
            b[3]=0;
            unsigned type=((unsigned)q[end-4]<<8)|q[end-3];
            if (type==1) {
                n=dns_rr(b,n,type,ttl,v->ip4,4);
                if (memcmp(v->ip4,v->tunnel,4)) n=dns_rr(b,n,type,ttl,v->tunnel,4);
            } else if (type==28) n=dns_rr(b,n,type,ttl,v->ip6,16);
            break;
        }
    }
    free(raw);
    free(l);
    return n;
}

int xs_dns_serve(struct xs_session *s, const struct xs_conf *c) {
    if (s->channel.mask != XS_DNS || s->channel.mode) return -1;
    int fd = -1;
    int count = 0;
    while (count < 256) {
        uint8_t op, *q, buf[4097];
        size_t n;
        uint32_t id;
        if (read_frame(s, &op, &id, &q, &n) || op != 1 || !dns_question(q,n)) break;
        size_t local=dns_internal(c,q,dns_question(q,n),buf);
        if (local) {
            if (emit(s,2,id,buf,local)) break;
            count++;
            continue;
        }
        if (fd<0) fd=loop_socket(c->resolver_port,0);
        if (fd<0 || send(fd,q,n,0)!=(ssize_t)n) break;
        struct pollfd f = { .fd = fd, .events = POLLIN };
        if (poll(&f, 1, 2000) <= 0) break;
        ssize_t k = recv(fd, buf, sizeof(buf), 0);
        if (k <= 0 || !dns_answer(q, n, buf, (size_t)k) || emit(s, 2, id, buf, (size_t)k)) break;
        count++;
    }
    if (fd>=0) close(fd);
    return count ? 0 : -1;
}

int xs_dns_query(struct xs_session *s, const uint8_t *q, size_t n, uint8_t **r, size_t *rn) {
    if (!dns_question(q, n) || s->channel.mask != XS_DNS) return -1;
    uint8_t op;
    uint32_t id, tag = ((uint32_t)q[0] << 8) | q[1];
    if (emit(s, 1, tag, q, n) || read_frame(s, &op, &id, r, rn) || op != 2 || id != tag ||
        !dns_answer(q, n, *r, *rn)) return -1;
    return 0;
}

/* QUIC отдаёт локальный дескриптор ещё до первого ответа ноды. В auto
 * пробуем TCP и при отказе рукопожатия. Запрос службы пока не отправлен. */
static int service_open(struct xs_session *s, const struct xs_conf *c,
                        const struct xs_secrets *sec, uint16_t mask, uint8_t mode) {
    int fd = -1;
    const struct xs_peer *pe = &c->peer[0];
#if defined(STEER_NET1_PLUGIN_xsteer) || defined(STEER_XS_QUIC)
    if (strcmp(c->transport, "tcp") && (!c->node_modes || (c->node_modes&2))) {
        struct qc_cfg q = { .host = pe->endpoint, .port = (uint16_t)pe->endpoint_port,
            .sni = c->sni, .insecure = 1, .brutal_bps = c->brutal_bps };
        fd = xs_quic_profile(c, &q, NULL);
        if (fd>=0) {
            if (!xs_session_start(s,fd,c,sec,0,mask,mode)) {
                s->quic = 1;
                return fd;
            }
            xs_quic_close(fd);
            fd=-1;
        }
    }
#endif
    {
        if (!strcmp(c->transport, "quic") || (c->node_modes && !(c->node_modes&1))) goto done;
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)pe->endpoint_port) };
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0 || inet_pton(AF_INET, pe->endpoint, &a.sin_addr) != 1) goto done;
        if (c->protect && c->protect(c->protect_arg,fd)) goto done;
        if (connect(fd, (void *)&a, sizeof(a))) {
            int error = 0;
            socklen_t len = sizeof(error);
            struct pollfd f = { .fd = fd, .events = POLLOUT };
            if (errno != EINPROGRESS || poll(&f, 1, 5000) <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error) goto done;
        }
        fd=xs_tcp_profile(c,fd);
        if (fd>=0 && !xs_session_start(s,fd,c,sec,0,mask,mode)) return fd;
    }
done:
    if (fd >= 0) close(fd);
    return -1;
}

static void service_close(struct xs_session *s) {
    if (s->quic) xs_quic_close(s->stream.fd);
    else close(s->stream.fd);
    xs_session_stop(s);
}

/* Каждый поток имеет собственные IK, буфер и состояние эпох. Между
 * потоками делятся только таблица заданий и дескриптор для pwrite. */
struct xd_job {
    const struct xs_conf *conf;
    struct xp_list *nodes;
    pthread_mutex_t lock;
    struct xs_probe_rate probe;
    unsigned width, count, size, piece;
    int fd;
    uint8_t id[32], hashes[128][32], root[32], state[128];
};

static uint64_t xd_num(const uint8_t *p, size_t n) {
    uint64_t v=0;
    while (n--) v=(v<<8)|*p++;
    return v;
}

static int xd_manifest(struct xd_job *j, const uint8_t *p, size_t n, int init) {
    if (n<80 || memcmp(p,"XDM1",4) || memcmp(p+16,j->id,32) || xd_num(p+4,8)>FILE_LIMIT) return -1;
    unsigned size=(unsigned)xd_num(p+4,8), piece=256u<<10;
    while (size>piece*128u) piece*=2;
    unsigned count=(size+piece-1)/piece;
    if (xd_num(p+12,4)!=piece || n!=80+32*count) return -1;
    if (!init) return j->size==size && !memcmp(j->root,p+48,32) && !memcmp(j->hashes,p+80,n-80) ? 0 : -1;
    uint8_t tree[128][32], pair[64];
    memcpy(tree,p+80,n-80);
    if (!count && sc_hash(SC_SHA256,"",0,tree[0])) return -1;
    for (unsigned k=count;k>1;k=(k+1)/2) {
        for (unsigned i=0;i<k;i+=2) {
            memcpy(pair,tree[i],32);
            memcpy(pair+32,tree[i+1<k?i+1:i],32);
            if (sc_hash(SC_SHA256,pair,sizeof pair,tree[i/2])) return -1;
        }
    }
    if (memcmp(tree[0],p+48,32)) return -1;
    j->count=count; j->size=size; j->piece=piece;
    memcpy(j->root,p+48,32);
    memcpy(j->hashes,p+80,n-80);
    return 0;
}

static void xd_close(struct xs_session *s, int ack) {
    if (ack && !emit(s,4,0,NULL,0)) wait_io(s,POLLIN);
    service_close(s);
    free(s);
}

static struct xs_session *xd_open(struct xd_job *j, unsigned path, int init) {
    struct xs_conf *c=malloc(sizeof *c);
    struct xs_session *s=calloc(1,sizeof *s);
    struct xs_secrets sec={.provider=1,.has_priv=1};
    int fd=-1;
    if (!c || !s || xc_random(sec.priv,32)) goto fail;
    *c=*j->conf;
    if (path && j->nodes->count) {
        struct xp_node *node=&j->nodes->node[(path-1)%j->nodes->count];
        if ((uint64_t)time(NULL)>=j->nodes->end ||
            !inet_ntop(AF_INET,&node->addr,c->peer[0].endpoint,sizeof c->peer[0].endpoint)) goto fail;
        c->node_modes=node->modes;
        c->peer[0].endpoint_port=node->port;
        memcpy(c->peer[0].pub,node->key,32);
        snprintf(c->trust.expected,sizeof c->trust.expected,"%s",node->name);
        if (!strcmp(c->transport,"tcp") && !(node->modes&1)) goto fail;
        if (!strcmp(c->transport,"quic") && !(node->modes&2)) goto fail;
        if (strcmp(c->transport,"tcp") && strcmp(c->transport,"quic") && !(node->modes&1))
            strcpy(c->transport,"quic");
    }
    fd=service_open(s,c,&sec,XS_DOWN,2);
    if (fd<0) goto fail;
    free(c);
    xs_conf_wipe(&sec);
    if (init<0) return s;
    uint8_t op,*p;
    uint32_t id;
    size_t n;
    if (!emit(s,7,0,j->id,32) && !read_frame(s,&op,&id,&p,&n) && !id && op==8 &&
        !xd_manifest(j,p,n,init)) return s;
    xd_close(s,0);
    return NULL;
fail:
    xs_conf_wipe(&sec);
    if (fd>=0) close(fd);
    free(c); free(s);
    return NULL;
}

static int xd_piece(struct xd_job *j, struct xs_session *s, unsigned i, uint8_t *buf,uint32_t rate) {
    unsigned off=i*j->piece, len=j->size-off;
    if (len>j->piece) len=j->piece;
    uint8_t hash[32];
    if (pread(j->fd,buf,len,off)==(ssize_t)len && !sc_hash(SC_SHA256,buf,len,hash) &&
        !memcmp(hash,j->hashes[i],32)) return 0;
    uint32_t request=htonl(rate);
    int change=s->channel.receive && rate!=s->channel.receive_kbps;
    if (emit(s,9,i+1,&request,change ? 4 : 0)) return -1;
    s->channel.receive_kbps=rate;
    size_t pos=0;
    for (;;) {
        uint8_t op,*p;
        size_t n;
        uint32_t id;
        if (read_frame(s,&op,&id,&p,&n) || id!=i+1) return -1;
        if (op==3 && !n && pos==len) break;
        if (op!=2 || !n || n>len-pos) return -1;
        memcpy(buf+pos,p,n);
        pos+=n;
    }
    if (sc_hash(SC_SHA256,buf,len,hash) || memcmp(hash,j->hashes[i],32)) return -1;
    return pwrite(j->fd,buf,len,off)==(ssize_t)len ? (int)len : -1;
}

struct xd_worker { struct xd_job *j; struct xs_session *s; unsigned path,id; };
static void *xd_work(void *ptr) {
    struct xd_worker *w=ptr;
    struct xd_job *j=w->j;
    struct xs_session *s=w->s ? w->s : xd_open(j,w->path,0);
    if (!s) return NULL;
    pthread_mutex_lock(&j->lock);
    j->width++;
    pthread_mutex_unlock(&j->lock);
    uint32_t offer=s->channel.receive_kbps;
    uint8_t *buf=malloc(j->piece);
    int rc=0;
    while (buf) {
        pthread_mutex_lock(&j->lock);
        unsigned i=0;
        while (i<j->count && j->state[i]) i++;
        if (i<j->count) j->state[i]=1;
        uint32_t rate=j->probe.rate ? j->probe.rate : offer;
        if (s->channel.mode==2) rate/=j->width;
        pthread_mutex_unlock(&j->lock);
        if (i==j->count) break;
        int bytes=xd_piece(j,s,i,buf,rate);
        rc=bytes<0;
        pthread_mutex_lock(&j->lock);
        if (bytes>0 && !j->conf->receive_kbps)
            xs_sample_piece(&j->probe,xp_us()/1000,w->id,(size_t)bytes);
        j->state[i]=rc ? 0 : 2;
        pthread_mutex_unlock(&j->lock);
        if (rc) break;
    }
    pthread_mutex_lock(&j->lock);
    j->width--;
    pthread_mutex_unlock(&j->lock);
    free(buf);
    xd_close(s,!rc);
    return NULL;
}

static int xd_file(struct xd_job *j, const char *output) {
    char part[PATH_MAX];
    if (snprintf(part,sizeof part,"%s.part",output)>=(int)sizeof part) return -1;
    struct xs_session *s=NULL;
    unsigned home=0;
    for (;home<=j->nodes->count;home++) if ((s=xd_open(j,home,1))) break;
    if (!s) return -2;
    int rc=-1;
    j->fd=open(part,O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    struct stat st;
    if (j->fd<0 || fstat(j->fd,&st) || !S_ISREG(st.st_mode) || st.st_nlink!=1 || st.st_size>FILE_LIMIT ||
        flock(j->fd,LOCK_EX|LOCK_NB)) {
        xd_close(s,0);
        goto done;
    }
    j->probe.start=xp_us()/1000;
    struct xd_worker workers[4]={{j,s,home,0}};
    pthread_t threads[3];
    unsigned started=0;
    for (unsigned i=1;i<4 && i<j->count;i++) {
        workers[i]=(struct xd_worker){j,NULL,i,i};
        if (!xs_thread(threads+started, xd_work,workers+i)) started++;
    }
    xd_work(workers);
    for (unsigned i=0;i<started;i++) pthread_join(threads[i],NULL);
    for (unsigned i=0;i<j->count;i++) {
        if (j->state[i]!=2) {
            workers[0].s=NULL;
            xd_work(workers);
            break;
        }
    }
    for (unsigned i=0;i<j->count;i++) if (j->state[i]!=2) goto done;
    uint8_t buf[16384],hash[32];
    struct sc_hash_ctx h;
    if (ftruncate(j->fd,j->size) || sc_hash_init(&h,SC_SHA256)) goto done;
    unsigned pos=0;
    while (pos<j->size) {
        ssize_t n=read(j->fd,buf,sizeof buf);
        if (n<=0 || sc_hash_update(&h,buf,(size_t)n)) break;
        pos+=(unsigned)n;
    }
    if (pos==j->size && !sc_hash_final(&h,hash) && !memcmp(hash,j->id,32) &&
        !fsync(j->fd) && !link(part,output) && !unlink(part)) rc=0;
    sc_hash_free(&h);
done:
    if (j->fd>=0) close(j->fd);
    return rc;
}

static int xd_nodes(struct xd_job *j) {
    j->nodes=calloc(1,sizeof *j->nodes);
    const struct xs_conf *c=j->conf;
    if (!j->nodes) return -1;
    if (c->nodes_n && xp_verify(j->nodes,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL))) return -1;
    return 0;
}

static int xd_fetch(struct xs_conf *c, const char *digest, const char *out) {
    struct xd_job j={.conf=c,.lock=PTHREAD_MUTEX_INITIALIZER};
    if (strlen(digest)!=64 || strspn(digest,"0123456789abcdefABCDEF")!=64) return -1;
    for (unsigned i=0;i<32;i++) if (sscanf(digest+2*i,"%2hhx",j.id+i)!=1) return -1;
    xs_history_load(c,NULL);
    int rc=xd_nodes(&j) ? -1 : xd_file(&j,out);
    if (j.probe.rate) {
        xs_record(c,time(NULL),j.probe.rate);
        xs_history_save(c,NULL);
    }
    free(j.nodes);
    pthread_mutex_destroy(&j.lock);
    return rc;
}

int cmd_xsteer_down(const char *profile, const char *digest, const char *out) {
    char err[256];
    struct xs_conf c;
    struct xs_secrets sec;
    if (xs_conf_load(profile,XS_ROLE_SPOKE,&c,&sec,err,sizeof err)) {
        fprintf(stderr,"%s\n",err);
        return 1;
    }
    xs_conf_wipe(&sec);
    if (!c.trust.enabled) return 1;
    int rc=xd_fetch(&c,digest,out);
    if (rc==-2) return cmd_xsteer_service(profile,digest,out,0);
    return rc ? 1 : 0;
}

int xs_save_settings(struct xs_conf *c, struct xs_secrets *sec, const char *path) {
    return save_profile(NULL,c,sec,path) ? 1 : 0;
}

static int request_cert(struct xs_conf *c, struct xs_secrets *sec, const char *path, int first) {
    /* В XSN5 видимая главная нода принимает заявку по IP. Выбранный
     * выход и его рабочее имя остаются в сохраняемой конфигурации. */
    struct xs_conf target=*c;
    if (first) { strcpy(target.transport,"tcp"); *target.sni=0; }
    if (c->nodes_n>=4 && c->nodes[3]=='5') {
        struct xp_list list;
        if (xp_verify(&list,c->nodes,c->nodes_n,&c->trust,(uint64_t)time(NULL))) return 1;
        for (unsigned i=0;i<list.count;i++) {
            const struct xp_node *v=&list.node[i];
            if (memcmp(v->key,list.main_key,32)) continue;
            if (!(v->modes&1) || !inet_ntop(AF_INET,&v->addr,target.peer->endpoint,sizeof target.peer->endpoint)) return 1;
            target.node_modes=v->modes;
            target.peer->endpoint_port=v->port;
            memcpy(target.peer->pub,v->key,32);
            strcpy(target.trust.expected,v->name);
            strcpy(target.transport,"tcp");
            strcpy(target.tls_name,target.peer->endpoint);
            break;
        }
    }
    int rc = -1;
    struct xs_session *s = calloc(1,sizeof *s);
    int fd = s ? service_open(s,&target,sec,XS_LINK,1) : -1;
    if (fd>=0) {
        rc=xs_service_client(s,c,sec,NULL,path);
        service_close(s);
    }
    free(s);
    /* Сохраняем тот же ключ для продолжения заявки после одобрения. */
    if (first && rc==2 && save_profile(NULL,c,sec,path)) return 1;
    return rc<0 ? 1 : rc;
}

int xs_fd_enroll(const struct xs_fd_options *o, const char *path, const char *out) {
    struct xs_conf c;
    struct xs_secrets sec={0};
    char err[256];
    int rc=1;
    if (path && out && !xs_conf_load(path,XS_ROLE_SPOKE,&c,&sec,err,sizeof err) && c.trust.enabled) {
        if (o) { c.protect=o->protect; c.protect_arg=o->arg; }
        rc=request_cert(&c,&sec,out,0);
    }
    xs_conf_wipe(&sec);
    return rc;
}

int xs_enroll_new(struct xs_conf *c, struct xs_secrets *sec, const char *path) {
    return request_cert(c,sec,path,1);
}

int cmd_xsteer_dns(const char *path, int port) {
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    if (xs_conf_load(path, XS_ROLE_SPOKE, &c, &sec, err, sizeof(err))) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    int fd = -1, local = -1;
    struct xs_session *s = calloc(1, sizeof(*s));
    if (!s || !c.trust.enabled || !c.trust.chain_n || (local = loop_socket(port, 1)) < 0) goto done;
    for (;;) {
        struct sockaddr_in from;
        socklen_t len = sizeof(from);
        uint8_t buf[4097], *r;
        size_t rn;
        ssize_t n = recvfrom(local, buf, sizeof(buf), 0, (void *)&from, &len);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (!dns_question(buf, (size_t)n)) continue;
        for (int attempt = 0; attempt < 2; attempt++) {
            if (fd < 0) {
                fd = service_open(s,&c,&sec,XS_DNS,0);
                if (fd < 0) break;
            }
            if (!xs_dns_query(s, buf, (size_t)n, &r, &rn)) {
                sendto(local, r, rn, 0, (void *)&from, len);
                break;
            }
            service_close(s);
            fd = -1;
        }
    }
done:
    if (fd >= 0) service_close(s);
    if (local >= 0) close(local);
    xs_conf_wipe(&sec);
    free(s);
    return 1;
}

int cmd_xsteer_service(const char *path, const char *digest, const char *output, int sync_list) {
    struct xs_conf c;
    struct xs_secrets sec;
    char err[256];
    if (xs_conf_load(path, XS_ROLE_SPOKE, &c, &sec, err, sizeof(err))) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    int rc = -1;
    if (!c.trust.enabled || (sync_list && !c.trust.chain_n) || (digest && xc_random(sec.priv, 32))) goto done;
    if (!sync_list && !digest) {
        rc=request_cert(&c,&sec,output,0);
        goto done;
    }
    struct xs_session *s = calloc(1, sizeof(*s));
    if (s && service_open(s,&c,&sec,digest ? XS_DOWN : XS_LINK,digest ? 2 : 0) >= 0) {
        rc = xs_service_client(s, &c, &sec, digest, output);
        service_close(s);
    }
    free(s);
done:
    xs_conf_wipe(&sec);
    if (rc < 0) fprintf(stderr, "отказ службы xsteer 2, проверьте профиль, права и файл назначения\n");
    return rc < 0 ? 1 : rc;
}

/* Ровно один источник на локальный порт, как у подключённого UDP-сокета. */
int cmd_xsteer_lossless(const char *path, int port) {
    char err[256];
    struct xs_conf c;
    struct xs_secrets sec;
    if (xs_conf_load(path, XS_ROLE_SPOKE, &c, &sec, err, sizeof(err))) {
        fprintf(stderr, "%s\n", err);
        return 1;
    }
    int fd = -1, dg = -1, local = -1, rc = 1;
    struct xs_session *s = calloc(1, sizeof(*s));
    if (!s || !c.trust.enabled || !c.trust.chain_n || !strcmp(c.transport, "tcp")) goto done;
    local = loop_socket(port, 1);
    if (local < 0) goto done;
    struct qc_cfg q = { .host = c.peer[0].endpoint, .port = (uint16_t)c.peer[0].endpoint_port,
                        .sni = c.sni, .insecure = 1, .brutal_bps = c.brutal_bps };
    fd = xs_quic_profile(&c, &q, &dg);
    if (fd < 0 || xs_session_start(s, fd, &c, &sec, 0, XS_LOSSLESS, 0)) goto done;
    struct xs_datagrams d;
    if (xs_datagrams_start(&d, s)) goto done;
    struct sockaddr_in source = {0};
    struct pollfd f[] = { { .fd = dg, .events = POLLIN }, { .fd = local, .events = POLLIN },
                          { .fd = fd, .events = POLLIN } };
    uint8_t packet[1133];
    for (;;) {
        int n = poll(f, 3, 30000);
        if (!n) { rc = 0; break; }
        if (n < 0 || f[2].revents || (uint64_t)time(NULL) >= d.until) break;
        if (f[1].revents & POLLIN) {
            struct sockaddr_in from;
            socklen_t len = sizeof(from);
            ssize_t k = recvfrom(local, packet + 16, 1101, 0, (void *)&from, &len);
            if (k <= 0 || k > 1100) continue;
            if (!source.sin_port) source = from;
            if (from.sin_port != source.sin_port || from.sin_addr.s_addr != source.sin_addr.s_addr) continue;
            if (!xs_datagram_seal(&d, packet, (size_t)k))
                send(dg, packet, (size_t)k + 32, MSG_NOSIGNAL);
        }
        if (f[0].revents & POLLIN) {
            ssize_t k = recv(dg, packet, sizeof(packet), 0);
            if (source.sin_port && k > 0 && !xs_datagram_open(&d, packet, (size_t)k))
                sendto(local, packet+16, (size_t)k-32, 0, (void *)&source, sizeof(source));
        }
    }
    xs_datagrams_stop(&d);
done:
    if (s) { xs_session_stop(s); free(s); }
    if (local >= 0) close(local);
    if (fd >= 0) xs_quic_close(fd);
    if (dg >= 0) close(dg);
    xs_conf_wipe(&sec);
    if (rc) fprintf(stderr, "отказ xlossless, требуется QUIC и право службы 5\n");
    return rc;
}

/* Режим 1 удостоверяет статический ключ даже при продлении без права
 * интерактивного xlink. Изменяем только копию проверенного профиля. */
static uint64_t update_time(const uint8_t *p) {
    uint64_t n=0;
    for (int i=0;i<8;i++) n=(n<<8)|p[i];
    return n;
}
static size_t update_len(const uint8_t *p) { return (size_t)p[0]*256+p[1]; }

static int issuer_ok(const struct xs_trust *t, const uint8_t *p, size_t n,
                     int role, uint64_t now) {
    const char *zone=strchr(t->expected,'.');
    if (!zone || strlen(++zone)<5 || n<128 || n!=128u+p[5] ||
        memcmp(p,"XSC3",4) || p[4]!=role || (role==5 ? update_len(p+6)!=31 : !(p[7]&XS_LINK)) ||
        strlen(zone)-4!=p[5] || memcmp(zone,p+64,p[5]) ||
        update_time(p+8)>now || now>=update_time(p+16)) return 0;
    if (!memcmp(p+32,(uint8_t[32]){0},32) || xs_revoked(t,p+32,now) || xs_revoked(t,t->root,now)) return 0;
    /* У уже закреплённого ключа Cross служит только префиксом.
     * При смене корня подпись прежнего ключа обязательна. */
    if (role==5 && !memcmp(t->root,p+32,32)) return 1;
    return !sc_ed25519_verify(t->root,p,n-64,p+n-64);
}

/* Отзыв устройства или издателя останавливает клиент. Отзыв ключа
 * отдельной ноды учитывается при следующей проверке маршрута. */
static int check_crl(struct xs_conf *c, const uint8_t *p,size_t n,
                     const uint8_t pub[32],const uint8_t hub_ca[32],
                     uint64_t now,uint64_t *revision) {
    if (n<22+128+64 || memcmp(p,"XSR2",4)) return -1;
    uint64_t stamp=update_time(p+4), rev=update_time(p+12);
    size_t ca=update_len(p+20);
    if (stamp>now+300 || stamp+300<now || rev<*revision ||
        ca>n-86 || (n-ca-86)%40 || (n-ca-86)/40>65536 ||
        !issuer_ok(&c->trust,p+22,ca,4,now) ||
        stamp<update_time(p+30) || stamp>=update_time(p+38) ||
        sc_ed25519_verify(p+54,p,n-64,p+n-64)) return -1;
    for (size_t i=22+ca;i<n-64;i+=40) {
        uint64_t end=update_time(p+i+32);
        if (end<=stamp || !memcmp(p+i,(uint8_t[32]){0},32)) return -1;
        if (end<=now) continue;
        if (!memcmp(p+i,pub,32) ||
            !memcmp(p+i,c->trust.root,32) || !memcmp(p+i,hub_ca,32) ||
            !memcmp(p+i,p+54,32)) return -2;
        for (size_t j=0;j<c->trust.chain_n;j+=XS_CERT_SIZE+c->trust.chain[j+5])
            if (!memcmp(p+i,c->trust.chain+j+32,32)) return -2;
    }
    if (xs_publish_crl(&c->trust,p+22+ca,(n-ca-86)/40)) return -1;
    *revision=rev;
    return 0;
}

static int apply_update(struct xs_conf *c, const struct xs_secrets *sec,
                    const uint8_t hub_ca[32],const uint8_t *p, size_t n,uint64_t *revision) {
    if (n<10 || memcmp(p,"XSU2",4) || c->nodes_n<58 || c->nodes[3]<'4') return -1;
    const uint8_t *field[3], *old=xs_leaf(&c->trust,NULL);
    if (!old) return -1;
    uint64_t now=(uint64_t)time(NULL), old_end=update_time(old+16);
    unsigned old_role=old[4], rights=(unsigned)update_len(old+6);
    size_t len[3];
    p+=4; n-=4;
    for (int i=0;i<3;i++) {
        if (n<2 || (len[i]=update_len(p))>n-2) return -1;
        if (i==2 && !len[i]) {
            if (n<6) return -1;
            len[i]=((size_t)update_len(p+2)<<16) | update_len(p+4);
            if (len[i]<=65535 || len[i]>n-6) return -1;
            p+=4; n-=4;
        }
        field[i]=p+2;
        p+=2+len[i]; n-=2+len[i];
    }
    struct xp_list prior, next;
    if (xp_verify(&prior,c->nodes,c->nodes_n,&c->trust,update_time(c->nodes+4))) return -1;
    struct xs_trust *t=&c->trust;
    int changed=0;
    if (len[0]) {
        const uint8_t *proof=field[0];
        if (len[0]>375 || !issuer_ok(t,proof,len[0],5,now) ||
            update_time(proof+16)-update_time(proof+8)>604800) return -1;
        if (memcmp(proof+32,t->root,32)) {
            memcpy(t->previous,t->root,32);
            t->previous_until=update_time(proof+16);
            memcpy(t->root,proof+32,32);
            changed=1;
        }
    }
    uint8_t pub[32];
    struct xs_cert me;
    /* После перезапуска в файле останется только новый корень. */
    struct xs_trust pinned=*t;
    pinned.previous_until=0;
    if (len[1]>sizeof t->chain || xc_x25519_public(sec->priv,pub) ||
        xs_cert_verify(&pinned,field[1],len[1],pub,0,XS_TUN,now,&me) ||
        me.role!=old_role || me.rights!=rights || (!changed && me.end<old_end) ||
        len[2]>sizeof c->nodes || len[2]<58 || field[2][3]<'4' ||
        memcmp(c->nodes+20,field[2]+20,37) ||
        update_time(field[2]+4)<update_time(c->nodes+4)) return -1;
    if (xp_verify(&next,field[2],len[2],t,now) || !next.sni_n || !prior.sni_n ||
        !xp_successor(&prior,&next) || (prior.serial && prior.serial==next.serial &&
        (len[2]!=c->nodes_n || memcmp(c->nodes,field[2],len[2])))) return -1;
    unsigned i=0;
    while (i<next.sni_n && strcmp(c->sni,next.sni[i])) i++;
    if (i==next.sni_n || !strcmp(c->sni,prior.first_sni)) strcpy(c->sni,next.first_sni);
    memcpy(t->chain,field[1],len[1]); t->chain_n=len[1];
    memcpy(c->nodes,field[2],len[2]); c->nodes_n=len[2];
    /* XSN5 может снять текущий выход. Проверка отзыва устройства
     * обязательна и в этом случае. Новый выход выбирает только слот 0. */
    for (i=0;i<next.count;i++)
        if (!memcmp(next.node[i].key,c->peer->pub,32) && !strcmp(next.node[i].name,t->expected)) break;
    if (i==next.count) {
        if (!next.serial) return -1;
        c->node_modes=0;
        c->node_kbps=0;
    } else if (xs_bind_node(c)) return -1;
    return check_crl(c,p,n,pub,hub_ca,now,revision);
}

/* Отказ на последней подписи не должен оставлять у вызывающего
 * частично принятый корень или сертификат. */
int xs_apply_update(struct xs_conf *c, const struct xs_secrets *sec,
                    const uint8_t hub_ca[32],const uint8_t *p, size_t n,uint64_t *revision) {
    struct xs_conf *next=malloc(sizeof *next);
    if (!next) return -1;
    *next=*c;
    int rc=apply_update(next,sec,hub_ca,p,n,revision);
    if (!rc) *c=*next;
    free(next);
    return rc;
}

int xs_fetch_update(int fd,struct xs_conf *c, const struct xs_secrets *sec,uint64_t *revision) {
    struct xs_session *s=calloc(1,sizeof *s);
    int rc=-1;
    uint8_t *raw=NULL;
    if (!s || xs_session_start(s,fd,c,sec,0,XS_LINK,1)) goto done;
    if (emit(s,14,0,NULL,0)) goto stop;
    size_t used=0, cap=0;
    uint64_t deadline=xp_us()+12000000;
    for (;;) {
        if (xp_us()>=deadline) goto stop;
        uint8_t op,*p;
        size_t n;
        uint32_t id;
        if (read_frame(s,&op,&id,&p,&n) || id || !n || n>8000 ||
            (op!=34 && (op!=33 || n!=8000)) || used+n>3*1024*1024) goto stop;
        if (used+n>cap) {
            cap=cap ? cap*2 : 8192;
            uint8_t *b=realloc(raw,cap);
            if (!b) goto stop;
            raw=b;
        }
        memcpy(raw+used,p,n); used+=n;
        if (op==34) break;
    }
    rc=xs_apply_update(c,sec,s->channel.peer.issuer,raw,used,revision);
    if (!rc) emit(s,4,0,NULL,0);
stop:
    xs_session_stop(s);
done:
    free(raw);
    free(s);
    return rc;
}

/* Как в cmd/xsteer/receive.go, ключ кэша — открытый ключ выхода.
 * В приложении каталог задаёт владелец, без него диск не трогаем. */
static int history_path(const struct xs_conf *c,const char *dir,char path[PATH_MAX],int create) {
    char cache[PATH_MAX],hex[65];
    if (!c->trust.enabled || c->receive_kbps) return -1;
    if (!dir) {
        const char *base=getenv("XDG_CACHE_HOME");
        int xdg=base && *base;
        if (!xdg) base=getenv("HOME");
        if (!base || *base!='/' || snprintf(cache,sizeof cache,"%s%s",base,xdg ? "" : "/.cache")>=PATH_MAX)
            return -1;
        if (create) mkdir(cache,0700);
        if (strlen(cache)+9>sizeof cache) return -1;
        strcat(cache,"/xsteer");
        if (create) mkdir(cache,0700);
        dir=cache;
    }
    if (!*dir) return -1;
    for (unsigned i=0;i<32;i++) snprintf(hex+2*i,3,"%02x",c->peer->pub[i]);
    return snprintf(path,PATH_MAX,"%s/receive-%s.json",dir,hex)>=PATH_MAX ? -1 : 0;
}
void xs_history_load(struct xs_conf *c,const char *dir) {
    c->cached_kbps=0;
    c->measured=0;
    char path[PATH_MAX];
    if (history_path(c,dir,path,0)) return;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd<0) return;
    char raw[128]={0};
    unsigned rate;
    long long at;
    if (read(fd,raw,sizeof raw-1)>0 && sscanf(raw,"{\"Kbps\":%u,\"Measured\":%lld}",&rate,&at)==2) {
        c->cached_kbps=rate;
        c->measured=at;
    }
    close(fd);
}
void xs_history_save(const struct xs_conf *c,const char *dir) {
    char path[PATH_MAX],tmp[PATH_MAX];
    if (history_path(c,dir,path,1) || snprintf(tmp,sizeof tmp,"%s.XXXXXX",path)>=PATH_MAX) return;
    int fd=mkstemp(tmp);
    if (fd<0) return;
    int rc=dprintf(fd,"{\"Kbps\":%u,\"Measured\":%lld}\n",c->cached_kbps,(long long)c->measured);
    if (close(fd) || rc<0 || rename(tmp,path)) unlink(tmp);
}
