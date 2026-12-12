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
#include <time.h>
#include <unistd.h>
#include "xsservice.h"
#include "xslink.h"
#include "xsquic.h"
#include "xspath.h"
#include "xscmd.h"
#include "scrypto.h"
#include "reality.h"
#include "wipe.h"

#define FILE_LIMIT (1u << 30)
/* Длина цепочки u16 и текст префикса IPv4 вместе с цепочкой. */
#define APPROVAL_MAX (XS_CHAIN_MAX + 2 + 18)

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
        ssize_t k = !fstat(fd, &st) && S_ISREG(st.st_mode) ? read(fd, buf, APPROVAL_MAX + 1) : -1;
        close(fd);
        return k > 0 && k <= APPROVAL_MAX ? emit(s, 3, id, buf, (size_t)k) : -1;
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
    char buf[XS_CONF_MAX], err[256];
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

/* Все вопросы зоны xst завершаются на хабе, включая отрицательные ответы. */
static size_t zone(const struct xs_conf *c,const uint8_t *q,size_t end,uint8_t *out) {
    char name[256];
    size_t used=0,last=0;
    int bad=0;
    for (size_t i=12;q[i];) {
        unsigned n=q[i++];
        if (used) name[used++]='.';
        last=used;
        for (unsigned j=0;j<n;j++) {
            unsigned ch=q[i++];
            if (!ch || ch=='.') bad=1;
            name[used++]=(char)(ch>='A' && ch<='Z'?ch+32:ch);
        }
    }
    name[used]=0;
    if (used-last!=3 || memcmp(name+last,"xst",3)) return 0;
    memcpy(out,q,end);
    out[2]=(uint8_t)(0x84|(q[2]&1));out[3]=3;
    out[10]=out[11]=0;
    if (!c || bad) return end;
    struct xp_list l;
    uint8_t raw[XP_MAX];
    if (!xp_load(&l,raw,c)) return end;
    unsigned typ=q[end-3];
    for (unsigned i=0;i<l.count;i++) {
        struct xp_node *v=l.node+i;
        if (strcmp(v->name,name)) continue;
        out[3]=0;
        if (typ!=1 && typ!=28) break;
        static const uint8_t mapped[12]={0,0,0,0,0,0,0,0,0,0,255,255}, zero[16];
        const uint8_t *val=typ==1?(uint8_t *)&v->addr:v->ipv6;
        unsigned n=typ==1?4:16;
        uint64_t now=(uint64_t)time(NULL);
        if (now>=l.end) break;
        uint8_t ttl=(uint8_t)(l.end-now>60?60:l.end-now);
        for (unsigned j=0;j<2;j++) {
            const uint8_t *ip=val;
            if (j) {
                if ((typ==1)!=(!memcmp(v->tunnel,mapped,12))) continue;
                ip=v->tunnel+(16-n);
                if (!memcmp(ip,val,n)) continue;
            }
            if (!memcmp(ip,zero,n)) continue;
            uint8_t rr[]={192,12,0,(uint8_t)typ,0,1,0,0,0,ttl,0,(uint8_t)n};
            memcpy(out+end,rr,sizeof rr);end+=sizeof rr;
            memcpy(out+end,ip,n);end+=n;out[7]++;
        }
        break;
    }
    return end;
}

int xs_dns_serve(struct xs_session *s, int port) {
    return xs_dns_zone(s,port,NULL);
}
int xs_dns_zone(struct xs_session *s, int port,const struct xs_conf *c) {
    if (s->channel.mask != XS_DNS || s->channel.mode) return -1;
    int fd = loop_socket(port, 0);
    if (fd<0 && !c) return -1;
    int count = 0;
    while (count < 256) {
        uint8_t op, *q, buf[4097];
        size_t n;
        uint32_t id;
        if (read_frame(s,&op,&id,&q,&n) || op!=1 || !dns_question(q,n)) break;
        size_t local=zone(c,q,dns_question(q,n),buf);
        if (local) {
            if (emit(s,2,id,buf,local)) break;
            count++;
            continue;
        }
        if (fd<0 || send(fd,q,n,0)!=(ssize_t)n) break;
        struct pollfd f = { .fd = fd, .events = POLLIN };
        if (poll(&f, 1, 2000) <= 0) break;
        ssize_t k = recv(fd, buf, sizeof(buf), 0);
        if (k <= 0 || !dns_answer(q, n, buf, (size_t)k) || emit(s, 2, id, buf, (size_t)k)) break;
        count++;
    }
    close(fd);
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

static int service_connect(const struct xs_conf *c) {
    int fd = -1;
    const struct xs_peer *pe = &c->peer[0];
#ifdef STEER_NET1_PLUGIN_xsteer
    if (c->ca_len || !strcmp(c->transport, "quic")) {
        struct qc_cfg q = { .host = pe->endpoint, .port = (uint16_t)pe->endpoint_port,
            .sni = c->sni, .insecure = 1, .brutal_bps = c->brutal_bps };
        fd = xs_quic_client(&q,c,NULL);
    } else
#endif
    {
        if (c->ca_len || !strcmp(c->transport, "quic")) goto done;
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)pe->endpoint_port) };
        fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (fd < 0 || inet_pton(AF_INET, pe->endpoint, &a.sin_addr) != 1) goto done;
        if (connect(fd, (void *)&a, sizeof(a))) {
            int error = 0;
            socklen_t len = sizeof(error);
            struct pollfd f = { .fd = fd, .events = POLLOUT };
            if (errno != EINPROGRESS || poll(&f, 1, 5000) <= 0 ||
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) || error) goto done;
        }
    }
    return fd;
done:
    if (fd >= 0) close(fd);
    return -1;
}

int xs_save_settings(struct xs_conf *c, struct xs_secrets *sec, const char *path) {
    return save_profile(NULL,c,sec,path) ? 1 : 0;
}

int xs_enroll_new(struct xs_conf *c, struct xs_secrets *sec, const char *path) {
    int fd = service_connect(c);
    int rc = -1;
    struct xs_session *s = calloc(1,sizeof *s);
    if (fd>=0 && s && !xs_session_start(s,fd,c,sec,0,XS_LINK,1)) {
        rc=enroll(s,c,sec,path);
        xs_session_stop(s);
    }
    if (fd>=0) close(fd);
    free(s);
    /* Сохраняем тот же ключ для продолжения заявки после одобрения. */
    if (rc==2 && save_profile(NULL,c,sec,path)) return 1;
    return rc<0 ? 1 : rc;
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
                fd = service_connect(&c);
                if (fd < 0) break;
                if (xs_session_start(s, fd, &c, &sec, 0, XS_DNS, 0)) {
                    close(fd);
                    fd = -1;
                    break;
                }
            }
            if (!xs_dns_query(s, buf, (size_t)n, &r, &rn)) {
                sendto(local, r, rn, 0, (void *)&from, len);
                break;
            }
            xs_session_stop(s);
            close(fd);
            fd = -1;
        }
    }
done:
    if (fd >= 0) { xs_session_stop(s); close(fd); }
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
    int fd = -1, rc = -1;
    if (!c.trust.enabled || (sync_list && !c.trust.chain_n) || (digest && xc_random(sec.priv, 32))) goto done;
    fd = service_connect(&c);
    if (fd < 0) goto done;
    struct xs_session *s = calloc(1, sizeof(*s));
    if (s && !xs_session_start(s, fd, &c, &sec, 0, digest ? XS_DOWN : XS_LINK, digest ? 2 : sync_list ? 0 : 1)) {
        rc = xs_service_client(s, &c, &sec, digest, output);
        xs_session_stop(s);
    }
    free(s);
done:
    xs_conf_wipe(&sec);
    if (fd >= 0) close(fd);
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
    fd = xs_quic_client(&q,&c,&dg);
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
    if (fd >= 0) close(fd);
    if (dg >= 0) close(dg);
    xs_conf_wipe(&sec);
    if (rc) fprintf(stderr, "отказ xlossless, требуется QUIC и право службы 5\n");
    return rc;
}
