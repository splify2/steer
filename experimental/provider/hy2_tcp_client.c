/* SPDX-License-Identifier: GPL-3.0-only */
#define _GNU_SOURCE
#include "hy2_tcp_client.h"
#include "hy2wire.h"
#include "quic.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#define WINDOW (64u * 1024u)
/* QUIC retains accepted upload bytes until ACK, independently of RX. */
#define TCP_SEND_LIMIT (128u * 1024u)
#define CA_MAX (1024u * 1024u)
#define PASSWORD_MAX 256u
#define NAME_MAX_BYTES 254u

/* Quotas and retirement are per backend. The two optional views of one
 * outbound pin exactly the same worker-prepared credentials until both drain. */
struct hy2_identity;
struct steer_hy2_profile {
    struct hy2_identity *identity;
    unsigned live, retired, tcp_limit;
    struct steer_hy2_udp_budget *udp_budget; /* owner-loop only; never shared via identity */
};
struct hy2_identity {
    uint64_t generation;
    struct qc_tls *tls;
    char upstream[INET6_ADDRSTRLEN], name[NAME_MAX_BYTES + 1], password[PASSWORD_MAX + 1];
    uint16_t port;
    unsigned owners; /* synchronized worker handoff, then owner-loop access only */
    struct steer_hy2_profile profiles[];
};

enum stage { TLS, AUTH_START, AUTH_RESPONSE, REQUEST, RESPONSE, PAYLOAD };
enum tx_state { TX_OPEN, TX_FIN, TX_WAIT_CLOSE };
struct steer_hy2_tcp {
    struct steer_hy2_profile *profile;
    struct qc *quic;
    uint64_t deadline;
    enum stage stage;
    enum steer_hy2_state state;
    int64_t auth_sid, sid, control_sid;
    int rx_fin;
    enum tx_state tx;
    char target[NAME_MAX_BYTES + 1];
    uint16_t port;
    struct hy2_tcp_response_stream response;
    size_t auth_len, head, used, rx_cap, until_grow;
    uint8_t auth[8192], rx[WINDOW], *extra_rx;
};

static int numeric(const char *s, uint8_t ip[16]) {
    if (inet_pton(AF_INET,s,ip)==1) return AF_INET;
    return inet_pton(AF_INET6,s,ip)==1 ? AF_INET6 : 0;
}
static int peer_address(const char *s) {
    uint8_t ip[16];
    int family=numeric(s,ip);
    if(family==AF_INET) return ip[0]>0&&ip[0]<224;
    if(family!=AF_INET6) return 0;
    struct in6_addr ipv6;
    memcpy(&ipv6,ip,sizeof ipv6);
    return !IN6_IS_ADDR_UNSPECIFIED(&ipv6)&&!IN6_IS_ADDR_MULTICAST(&ipv6)&&
        !IN6_IS_ADDR_LINKLOCAL(&ipv6)&&!IN6_IS_ADDR_V4MAPPED(&ipv6);
}
static int name(const char *s,int absolute) {
    if(!s) return 0;
    size_t n=strnlen(s,NAME_MAX_BYTES+1),label=0;
    if(!n||n>NAME_MAX_BYTES) return 0;
    uint8_t ip[16];
    if(numeric(s,ip)) return 1;
    if(absolute&&s[n-1]=='.') n--;
    if(!n||n>253) return 0;
    for(size_t i=0;i<n;i++) {
        unsigned c=(unsigned char)s[i];
        if(c=='.') {
            if(!label||s[i-1]=='-') return 0;
            label=0;
        } else {
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-')||
               (!label&&c=='-')||++label>63) return 0;
        }
    }
    return label&&s[n-1]!='-';
}

static struct qc_tls *load_ca(const char *path) {
    struct qc_tls *tls=NULL;
    uint8_t *data=NULL,extra;
    struct stat st;
    size_t done=0;
    if(!path||!*path||strnlen(path,PATH_MAX)>=PATH_MAX) return NULL;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOCTTY|O_NONBLOCK);
    if(fd<0) return NULL;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<=0||st.st_size>CA_MAX) goto end;
    size_t length=(size_t)st.st_size;
    data=malloc(length);
    if(!data) goto end;
    while(done<length) {
        ssize_t n=read(fd,data+done,length-done);
        if(n<0&&errno==EINTR) continue;
        if(n<=0) goto end;
        done+=(size_t)n;
    }
    ssize_t n;
    do { n=read(fd,&extra,1); } while(n<0&&errno==EINTR);
    if(n==0) tls=qc_tls_new(0,data,length,NULL);
end:
    free(data);
    close(fd);
    return tls;
}

int steer_hy2_profile_prepare_pair(uint64_t generation,const char *upstream,uint16_t port,
    const char *tls_name,const char *ca_path,const char *password,struct steer_hy2_profile **out,
    struct steer_hy2_profile **datagram) {
    if(datagram) *datagram=NULL;
    if(!out) return -1;
    *out=NULL;
    if(out==datagram) return -1;
    if(!generation||!upstream||strnlen(upstream,INET6_ADDRSTRLEN)>=INET6_ADDRSTRLEN||
       !peer_address(upstream)||!port||!name(tls_name,0)||!password) return -1;
    size_t n=strnlen(password,PASSWORD_MAX+1);
    if(!n||n>PASSWORD_MAX) return -1;
    for(size_t i=0;i<n;i++) if((unsigned char)password[i]<0x21||(unsigned char)password[i]>0x7e) return -1;
    /* A successful nonblocking entropy check establishes CRNG readiness before
     * handing off to qc/wolfSSL's regular getrandom calls on the owner. */
    uint8_t ready;
    if(getrandom(&ready,1,GRND_NONBLOCK)!=1) return -1;
    unsigned count=datagram?2:1;
    struct hy2_identity *id=calloc(1,sizeof *id + count*sizeof id->profiles[0]);
    if(!id) return -1;
    id->tls=load_ca(ca_path);
    if(!id->tls) { free(id);return -1; }
    strcpy(id->upstream,upstream);
    strcpy(id->name,tls_name);
    memcpy(id->password,password,n+1);
    id->port=port;
    id->generation=generation;
    id->owners=count;
    for(unsigned i=0;i<count;i++) {
        id->profiles[i].identity=id;
        id->profiles[i].tcp_limit=STEER_HY2_DEFAULT_FLOWS;
    }
    *out=&id->profiles[0];
    if(datagram) *datagram=&id->profiles[1];
    return 0;
}

int steer_hy2_profile_prepare(uint64_t generation,const char *upstream,uint16_t port,
    const char *tls_name,const char *ca_path,const char *password,struct steer_hy2_profile **out) {
    return steer_hy2_profile_prepare_pair(generation,upstream,port,tls_name,ca_path,password,out,NULL);
}

int steer_hy2_profile_set_tcp_limit(struct steer_hy2_profile *p,unsigned limit) {
    if(!p||p->live||p->retired||
       (limit!=STEER_HY2_DEFAULT_FLOWS&&limit!=STEER_HY2_EXPANDED_TCP_FLOWS&&
        limit!=STEER_HY2_MAX_TCP_FLOWS))return -1;
    p->tcp_limit=limit;
    return 0;
}

void steer_hy2_profile_retire(struct steer_hy2_profile *p) {
    if(p) p->retired=1;
}
int steer_hy2_profile_destroy(struct steer_hy2_profile *p) {
    if(!p) return 0;
    if(p->live) return -1;
    struct hy2_identity *id=p->identity;
    p->retired=1;
    p->identity=NULL;
    if(!--id->owners) {
        qc_tls_free(id->tls);
        explicit_bzero(id->password,sizeof id->password);
        free(id);
    }
    return 0;
}

static void fail(struct steer_hy2_tcp *f,enum steer_hy2_state state) {
    if(f->state<=STEER_HY2_READY) {
        f->state=state;
        f->used=0;
    }
}

static void handshake(void *user) {
    struct steer_hy2_tcp *f=user;
    if(f->state==STEER_HY2_OPENING) f->stage=AUTH_START;
}
static void connection_closed(void *user,int reason,const char *why) {
    struct steer_hy2_tcp *f=user;
    (void)reason;
    (void)why;
    fail(f,STEER_HY2_UNAVAILABLE);
}
static void stream_closed(void *user,int64_t sid,uint64_t error) {
    struct steer_hy2_tcp *f=user;
    if(f->state==STEER_HY2_OPENING&&sid==f->auth_sid&&f->stage==AUTH_RESPONSE)
        fail(f,STEER_HY2_REJECTED);
    if(sid!=f->sid||f->state>STEER_HY2_READY) return;
    unsigned flags=qc_stream_terminal_flags(f->quic,sid);
    /* Upstream can FIN its reply and cancel its reader with STOP(0).
     * This is not a reset of our receive side. Never forgive lost upload. */
    if(!error && f->stage==PAYLOAD && f->rx_fin &&
       ((flags==QC_STREAM_TERMINAL_AVAILABLE && f->tx==TX_FIN) ||
        (flags==(QC_STREAM_TERMINAL_AVAILABLE|QC_STREAM_TX_RESET) &&
         qc_stream_terminal_tx_acked(f->quic,sid)))) f->state=STEER_HY2_FINISHED;
    else fail(f,STEER_HY2_UNAVAILABLE);
}
/* Return the contiguous part of a logical ring range. The second segment
 * exists only after growth; neither a read nor a write assumes adjacency. */
static size_t rx_piece(struct steer_hy2_tcp *f,size_t pos,size_t n,uint8_t **p) {
    size_t off=pos&(WINDOW-1);
    *p=(pos<WINDOW?f->rx:f->extra_rx)+off;
    return n<WINDOW-off?n:WINDOW-off;
}
static void stream_data(void *user,int64_t sid,const uint8_t *d,size_t n,int fin) {
    struct steer_hy2_tcp *f=user;
    if(f->state>STEER_HY2_READY) return;
    if(f->stage==AUTH_RESPONSE&&sid==f->auth_sid) {
        struct hy2_auth_resp r;
        if(n>sizeof f->auth-f->auth_len) { fail(f,STEER_HY2_REJECTED);return; }
        if(n) memcpy(f->auth+f->auth_len,d,n);
        f->auth_len+=n;
        qc_stream_consumed(f->quic,sid,n);
        int result=hy2_auth_response_strict(f->auth,f->auth_len,&r,NULL);
        if(result==1&&r.status==HY2_AUTH_OK) f->stage=REQUEST;
        else if(result||fin||f->auth_len==sizeof f->auth) fail(f,STEER_HY2_REJECTED);
        return;
    }
    if(sid!=f->sid) { qc_stream_consumed(f->quic,sid,n);return; }
    if(f->stage==RESPONSE) {
        size_t consumed=0;
        struct hy2_tcp_resp response;
        int result=hy2_tcp_response_feed(&f->response,d,n,&consumed,&response);
        if(result<0||(result==0&&fin)||(result>0&&!response.ok)) {
            fail(f,STEER_HY2_REJECTED);return;
        }
        qc_stream_consumed(f->quic,sid,consumed);
        if(!result) return;
        f->stage=PAYLOAD;
        f->state=STEER_HY2_READY;
        if(consumed) d+=consumed;
        n-=consumed;
    }
    if(f->stage!=PAYLOAD||n>f->rx_cap-f->used) { fail(f,STEER_HY2_UNAVAILABLE);return; }
    for(size_t done=0;done<n;) {
        uint8_t *dst;
        size_t pos=(f->head+f->used+done)&(f->rx_cap-1);
        size_t part=rx_piece(f,pos,n-done,&dst);
        memcpy(dst,d+done,part);done+=part;
    }
    f->used+=n;
    if(fin) f->rx_fin=1;
}
static const struct qc_ops ops={
    .on_handshake=handshake,.on_closed=connection_closed,
    .on_stream_data=stream_data,.on_stream_close=stream_closed
};

/* Initiate only after returning from the transport callbacks. If the peer
 * temporarily has no stream credit, retry after subsequent QUIC events. */
static void advance(struct steer_hy2_tcp *f) {
    if(f->state!=STEER_HY2_OPENING) return;
    uint8_t wire[1400];
    if(f->stage==AUTH_START) {
        int result;
        if(f->control_sid<0) {
            result=qc_stream_open_uni(f->quic,&f->control_sid);
            if(result==QC_EAGAIN) return;
            if(result) goto broken;
            size_t n=hy2_h3_control(wire,sizeof wire);
            if(!n||qc_stream_send(f->quic,f->control_sid,wire,n,0)!=(ssize_t)n) goto broken;
        }
        result=qc_stream_open(f->quic,&f->auth_sid);
        if(result==QC_EAGAIN) return;
        if(result) goto broken;
        size_t n=hy2_auth_request(wire,sizeof wire,f->profile->identity->password,0,64);
        ssize_t accepted=n?qc_stream_send(f->quic,f->auth_sid,wire,n,1):-1;
        explicit_bzero(wire,sizeof wire);
        if(accepted<0||(size_t)accepted!=n) goto broken;
        f->stage=AUTH_RESPONSE;
    } else if(f->stage==REQUEST) {
        int result=qc_stream_open(f->quic,&f->sid);
        if(result==QC_EAGAIN) return;
        if(result) goto broken;
        size_t n=hy2_tcp_request(wire,sizeof wire,f->target,f->port,32);
        if(!n||qc_stream_send(f->quic,f->sid,wire,n,0)!=(ssize_t)n) goto broken;
        f->stage=RESPONSE;
    }
    return;
broken:
    fail(f,STEER_HY2_UNAVAILABLE);
}

int steer_hy2_tcp_open(struct steer_hy2_profile *p,uint64_t generation,const char *target,
    uint16_t port,uint64_t now,uint64_t deadline,struct steer_hy2_tcp **out) {
    if(!out) return -1;
    *out=NULL;
    if(!p||p->retired||p->identity->generation!=generation||p->live>=p->tcp_limit||
       !name(target,1)||!port||deadline<=now) return -1;
    struct steer_hy2_tcp *f=calloc(1,sizeof *f);
    if(!f) return -1;
    f->rx_cap=f->until_grow=WINDOW;
    f->profile=p;
    f->deadline=deadline;
    f->port=port;
    strcpy(f->target,target);
    f->sid=f->control_sid=f->auth_sid=-1;
    const struct hy2_identity *id=p->identity;
    struct qc_cfg cfg={.host=id->upstream,.port=id->port,.sni=id->name,.alpn="h3",.tls=id->tls,
        .flow_manual=1,.bbr=1,.keepalive_ms=10000,.max_data=2*WINDOW,.max_stream_data=WINDOW,
        .send_buf=TCP_SEND_LIMIT};
    if(qc_open(&cfg,&ops,f,&f->quic)) { free(f);return -1; }
    p->live++;
    *out=f;
    return 0;
}
int steer_hy2_tcp_fd(const struct steer_hy2_tcp *f) { return qc_fd(f->quic); }
int steer_hy2_tcp_timeout(struct steer_hy2_tcp *f,uint64_t now) {
    if(f->state>STEER_HY2_READY) return -1;
    int timeout=qc_timeout_ms(f->quic);
    if(f->state==STEER_HY2_OPENING) {
        uint64_t left=f->deadline>now?f->deadline-now:0;
        if(timeout<0||left<(uint64_t)timeout) timeout=left>INT_MAX?INT_MAX:(int)left;
    }
    return timeout;
}
void steer_hy2_tcp_drive(struct steer_hy2_tcp *f,uint64_t now,int readable) {
    if(f->state>STEER_HY2_READY) return;
    if(f->state==STEER_HY2_OPENING&&now>=f->deadline) { fail(f,STEER_HY2_TIMEOUT);return; }
    if(readable) (void)qc_on_readable(f->quic);
    if(f->state<=STEER_HY2_READY&&qc_timeout_ms(f->quic)==0) (void)qc_on_timer(f->quic);
    advance(f);
}
enum steer_hy2_state steer_hy2_tcp_state(const struct steer_hy2_tcp *f) { return f->state; }
size_t steer_hy2_tcp_room(const struct steer_hy2_tcp *f) {
    return f->state==STEER_HY2_READY&&f->tx==TX_OPEN?qc_stream_room(f->quic,f->sid):0;
}
/* One optional stream-only grant after a window of useful reads. Back it
 * first. A failed allocation keeps the small ring, without retrying per read. */
static int maybe_grow_rx(struct steer_hy2_tcp *f,size_t n) {
    if(!f->until_grow||f->rx_fin) return 0;
    if(n<f->until_grow) { f->until_grow-=n;return 0; }
    f->until_grow=0;
    uint8_t *rx=malloc(WINDOW);
    if(!rx) return 0;
    /* A wrapped unread suffix used to start at offset zero. In the larger
     * ring the same suffix follows the first segment; copy only that suffix. */
    size_t end=f->head+f->used;
    if(end>WINDOW) memcpy(rx,f->rx,end-WINDOW);
    f->extra_rx=rx;
    f->rx_cap=2*WINDOW;
    return qc_stream_grow_rx(f->quic,f->sid,WINDOW);
}
ssize_t steer_hy2_tcp_read(struct steer_hy2_tcp *f,void *out,size_t cap) {
    if(!out||!cap||f->state>STEER_HY2_FINISHED) return -1;
    if(!f->used) {
        if(!f->rx_fin) return -2;
        /* Don't publish EOF ahead of a terminal error for accepted bytes.
         * A true half-close still works without waiting for local FIN. */
        if(f->state==STEER_HY2_READY &&
           (f->tx==TX_WAIT_CLOSE || qc_stream_buffered(f->quic,f->sid))) return -2;
        return 0;
    }
    size_t n=f->used<cap?f->used:cap;
    for(size_t done=0;done<n;) {
        uint8_t *src;
        size_t part=rx_piece(f,f->head,n-done,&src);
        memcpy((uint8_t *)out+done,src,part);
        f->head=(f->head+part)&(f->rx_cap-1);done+=part;
    }
    f->used-=n;
    if(f->state==STEER_HY2_READY) {
        if(maybe_grow_rx(f,n)) { fail(f,STEER_HY2_UNAVAILABLE);return -1; }
        qc_stream_consumed(f->quic,f->sid,n);
        qc_flush_credit(f->quic);
    }
    return (ssize_t)n;
}
ssize_t steer_hy2_tcp_write(struct steer_hy2_tcp *f,const void *data,size_t n) {
    if(f->state!=STEER_HY2_READY||f->tx!=TX_OPEN||(!data&&n)) return -1;
    ssize_t result=qc_stream_send(f->quic,f->sid,data,n,0);
    if(result<0) fail(f,STEER_HY2_UNAVAILABLE);
    return f->state>STEER_HY2_READY?-1:result;
}
int steer_hy2_tcp_shutdown_write(struct steer_hy2_tcp *f) {
    if(f->state==STEER_HY2_FINISHED && f->tx!=TX_FIN) { f->tx=TX_FIN;return 0; }
    if(f->state!=STEER_HY2_READY||f->tx==TX_FIN) return -1;
    if(f->tx==TX_WAIT_CLOSE) return -2;
    f->tx=TX_FIN;
    ssize_t n=qc_stream_send(f->quic,f->sid,NULL,0,1);
    /* A STOP can precede both our empty FIN and the last reply bytes.
     * Keep FINISH pending, not successful, until we know the terminal flags. */
    if(n==QC_ENOSTREAM && f->state==STEER_HY2_READY && !qc_stream_buffered(f->quic,f->sid)) {
        f->tx=TX_WAIT_CLOSE;return -2;
    }
    if(n<0) fail(f,STEER_HY2_UNAVAILABLE);
    return f->state>STEER_HY2_FINISHED?-1:0;
}
void steer_hy2_tcp_destroy(struct steer_hy2_tcp *f) {
    if(!f) return;
    qc_close(f->quic,0);
    qc_free(f->quic);
    f->profile->live--;
    free(f->extra_rx);
    free(f);
}

/* Paired views share identity, not live quotas. Attach only to the UDP view
 * on the owner loop; the host budget survives retirement of either view. */
int steer_hy2_profile_expand_udp(struct steer_hy2_profile *p,struct steer_hy2_udp_budget *budget) {
    if (!p || !budget || p->live || p->retired || p->udp_budget) return -1;
    p->udp_budget=budget;
    return 0;
}
int steer_hy2_udp_target_allowed(const char *s) { return s && peer_address(s); }
struct steer_hy2_udp {
    struct steer_hy2_profile *profile;
    struct qc *quic;
    uint64_t deadline;
    enum stage stage;
    enum steer_hy2_state state;
    int64_t auth_sid, control_sid;
    uint32_t session;
    uint16_t packet;
    char address[264];
    size_t auth_len, received;
    int receive_present;
    uint8_t auth[8192], rx[STEER_HY2_UDP_PAYLOAD_MAX];
};

static void udp_fail(struct steer_hy2_udp *f, enum steer_hy2_state state) {
    if (f->state <= STEER_HY2_READY) { f->state = state; f->received = 0; f->receive_present = 0; }
}
static void udp_handshake(void *user) {
    struct steer_hy2_udp *f = user;
    if (f->state == STEER_HY2_OPENING) f->stage = AUTH_START;
}
static void udp_closed(void *user, int reason, const char *why) {
    (void)reason; (void)why;
    udp_fail(user, STEER_HY2_UNAVAILABLE);
}
static void udp_stream_closed(void *user, int64_t sid, uint64_t error) {
    struct steer_hy2_udp *f = user;
    (void)error;
    if (f->state == STEER_HY2_OPENING && sid == f->auth_sid && f->stage == AUTH_RESPONSE)
        udp_fail(f, STEER_HY2_REJECTED);
}
static void udp_stream_data(void *user, int64_t sid, const uint8_t *data, size_t n, int fin) {
    struct steer_hy2_udp *f = user;
    if (f->state > STEER_HY2_READY) return;
    if (f->stage != AUTH_RESPONSE || sid != f->auth_sid) {
        qc_stream_consumed(f->quic, sid, n);
        return;
    }
    struct hy2_auth_resp r;
    if (n > sizeof f->auth - f->auth_len) { udp_fail(f, STEER_HY2_REJECTED); return; }
    if (n) memcpy(f->auth + f->auth_len, data, n);
    f->auth_len += n;
    qc_stream_consumed(f->quic, sid, n);
    int result = hy2_auth_response_strict(f->auth, f->auth_len, &r, NULL);
    if (result == 1 && r.status == HY2_AUTH_OK && r.udp) {
        uint8_t header[320];
        size_t n = hy2_udp_header(header, sizeof header, f->session, 0, 0, 1, f->address);
        if (!n || qc_datagram_max(f->quic) <= n) udp_fail(f, STEER_HY2_REJECTED);
        else f->state = STEER_HY2_READY;
    } else if (result || fin || f->auth_len == sizeof f->auth) {
        udp_fail(f, STEER_HY2_REJECTED);
    }
}
static void udp_datagram(void *user, const uint8_t *data, size_t n) {
    struct steer_hy2_udp *f = user;
    struct hy2_udp_msg m;
    if (f->state != STEER_HY2_READY || f->receive_present ||
        hy2_udp_parse(data, n, &m) || m.sid != f->session ||
        strcmp(m.addr, f->address) || m.nfrag != 1 || m.frag != 0 ||
        m.n > sizeof f->rx) return;
    if (m.n) memcpy(f->rx, m.data, m.n);
    f->received = m.n;
    f->receive_present = 1;
}
static const struct qc_ops udp_ops = {
    .on_handshake = udp_handshake, .on_closed = udp_closed,
    .on_stream_data = udp_stream_data, .on_stream_close = udp_stream_closed,
    .on_datagram = udp_datagram
};

static void udp_advance(struct steer_hy2_udp *f) {
    if (f->state != STEER_HY2_OPENING || f->stage != AUTH_START) return;
    uint8_t wire[1400];
    int result;
    if (f->control_sid < 0) {
        result = qc_stream_open_uni(f->quic, &f->control_sid);
        if (result == QC_EAGAIN) return;
        if (result) goto broken;
        size_t n = hy2_h3_control(wire, sizeof wire);
        if (!n || qc_stream_send(f->quic, f->control_sid, wire, n, 0) != (ssize_t)n) goto broken;
    }
    result = qc_stream_open(f->quic, &f->auth_sid);
    if (result == QC_EAGAIN) return;
    if (result) goto broken;
    size_t n = hy2_auth_request(wire, sizeof wire, f->profile->identity->password, 0, 64);
    ssize_t accepted = n ? qc_stream_send(f->quic, f->auth_sid, wire, n, 1) : -1;
    explicit_bzero(wire, sizeof wire);
    if (accepted < 0 || (size_t)accepted != n) goto broken;
    f->stage = AUTH_RESPONSE;
    return;
broken:
    explicit_bzero(wire, sizeof wire);
    udp_fail(f, STEER_HY2_UNAVAILABLE);
}

int steer_hy2_udp_open(struct steer_hy2_profile *p, uint64_t generation, const char *target,
    uint16_t port, uint64_t now, uint64_t deadline, struct steer_hy2_udp **out) {
    if (!out) return -1;
    *out = NULL;
    uint8_t ip[16];
    char canonical[INET6_ADDRSTRLEN];
    int family = target ? numeric(target, ip) : 0;
    if (!p || p->retired || p->identity->generation != generation ||
        (p->udp_budget ? (p->udp_budget->live >= STEER_HY2_OPT_UDP_FLOWS || p->live >= STEER_HY2_OPT_UDP_FLOWS) :
                         p->live >= STEER_HY2_DEFAULT_FLOWS) ||
        !family || !inet_ntop(family, ip, canonical, sizeof canonical) || !peer_address(canonical) ||
        !port || deadline <= now) return -1;
    struct steer_hy2_udp *f = calloc(1, sizeof *f);
    if (!f) return -1;
    int len = snprintf(f->address, sizeof f->address, family == AF_INET6 ? "[%s]:%u" : "%s:%u",
                       canonical, (unsigned)port);
    if (len <= 0 || (size_t)len >= sizeof f->address ||
        getrandom(&f->session, sizeof f->session, 0) != (ssize_t)sizeof f->session) {
        free(f); return -1;
    }
    f->profile = p; f->deadline = deadline; f->auth_sid = f->control_sid = -1;
    const struct hy2_identity *id=p->identity;
    struct qc_cfg cfg = { .host=id->upstream, .port=id->port, .sni=id->name, .alpn="h3", .tls=id->tls,
        .flow_manual=1, .bbr=1, .keepalive_ms=10000, .max_data=2*WINDOW, .max_stream_data=WINDOW,
        .send_buf=WINDOW, .datagram_max=1200 };
    if (qc_open(&cfg, &udp_ops, f, &f->quic)) { free(f); return -1; }
    if (p->udp_budget) p->udp_budget->live++;
    p->live++; *out = f; return 0;
}
int steer_hy2_udp_fd(const struct steer_hy2_udp *f) { return qc_fd(f->quic); }
int steer_hy2_udp_timeout(struct steer_hy2_udp *f, uint64_t now) {
    if (f->state > STEER_HY2_READY) return -1;
    int timeout = qc_timeout_ms(f->quic);
    if (f->state == STEER_HY2_OPENING) {
        uint64_t left = f->deadline > now ? f->deadline - now : 0;
        if (timeout < 0 || left < (uint64_t)timeout) timeout = left > INT_MAX ? INT_MAX : (int)left;
    }
    return timeout;
}
void steer_hy2_udp_drive(struct steer_hy2_udp *f, uint64_t now, int readable) {
    if (f->state > STEER_HY2_READY) return;
    if (f->state == STEER_HY2_OPENING && now >= f->deadline) { udp_fail(f, STEER_HY2_TIMEOUT); return; }
    if (readable) (void)qc_on_readable(f->quic);
    if (f->state <= STEER_HY2_READY && qc_timeout_ms(f->quic) == 0) (void)qc_on_timer(f->quic);
    udp_advance(f);
}
enum steer_hy2_state steer_hy2_udp_state(const struct steer_hy2_udp *f) { return f->state; }
size_t steer_hy2_udp_message_limit(const struct steer_hy2_udp *f) {
    if (!f || f->state != STEER_HY2_READY) return 0;
    uint8_t header[320];
    size_t head=hy2_udp_header(header,sizeof header,f->session,0,0,1,f->address);
    size_t cap=qc_datagram_max(f->quic);
    if (!head || cap<=head) return 0;
    cap-=head;
    return cap<STEER_HY2_UDP_PAYLOAD_MAX?cap:STEER_HY2_UDP_PAYLOAD_MAX;
}
int steer_hy2_udp_send(struct steer_hy2_udp *f, const void *data, size_t n) {
    if (!f || f->state != STEER_HY2_READY || (!data && n) || n > STEER_HY2_UDP_PAYLOAD_MAX) return -1;
    uint8_t wire[1200];
    size_t head = hy2_udp_header(wire, sizeof wire, f->session, ++f->packet, 0, 1, f->address);
    if (!head || n > sizeof wire - head || head + n > qc_datagram_max(f->quic)) return -1;
    if (n) memcpy(wire + head, data, n);
    int result = qc_datagram_send(f->quic, wire, head + n);
    if (f->state != STEER_HY2_READY) return -1;
    return result == QC_EAGAIN ? -2 : result ? -1 : 0;
}
ssize_t steer_hy2_udp_receive(struct steer_hy2_udp *f, void *out, size_t cap) {
    if (!f || f->state != STEER_HY2_READY || !out) return -1;
    if (!f->receive_present) return -2;
    if (cap < f->received) return -1;
    size_t n = f->received;
    if (n) memcpy(out, f->rx, n);
    f->received = 0; f->receive_present = 0;
    return (ssize_t)n;
}
void steer_hy2_udp_discard(struct steer_hy2_udp *f) {
    if (f) { f->received = 0; f->receive_present = 0; }
}
#ifdef STEER_HY2_UDP_TEST
int steer_hy2_udp_test_inject(struct steer_hy2_udp *f, const void *data, size_t n) {
    if (!f || (!data && n) || n > STEER_HY2_UDP_PAYLOAD_MAX) return -1;
    uint8_t wire[1200];
    size_t head = hy2_udp_header(wire, sizeof wire, f->session, 0, 0, 1, f->address);
    if (!head || n > sizeof wire - head) return -1;
    if (n) memcpy(wire + head, data, n);
    udp_datagram(f, wire, head + n);
    return 0;
}
#endif
void steer_hy2_udp_destroy(struct steer_hy2_udp *f) {
    if (!f) return;
    qc_close(f->quic, 0); qc_free(f->quic);
    if (f->profile->udp_budget) f->profile->udp_budget->live--;
    f->profile->live--; free(f);
}
