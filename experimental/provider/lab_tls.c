/* SPDX-License-Identifier: GPL-3.0-only */
#include "lab_tls.h"
#include "lab_reality.h"
#include "lab_venc.h"
#include "vision.h"
#include "wipe.h"
#include <string.h>
#include "inbound_tls.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <wolfssl/ssl.h>

struct steer_lab_tls_server {
    WOLFSSL_CTX *ctx;
    struct lab_reality_config *reality;
    struct lab_venc_config *venc;
};
struct vision_flow {
    struct vision frames;
    uint8_t out[16384];
    uint32_t wire, sent, body;
    int header_sent, direct, switch_after_write;
    uint8_t prefix[6];
    size_t prefix_n;
};
struct steer_lab_tls {
    WOLFSSL *ssl;
    struct lab_reality *reality;
    struct vision_flow *flow;
    struct lab_venc *venc;
    int fd, accepted;
};

static int receive(WOLFSSL *ssl, char *buf, int size, void *arg)
{
    struct steer_lab_tls *tls = arg;
    ssize_t n;
    (void)ssl;
    do { n = recv(tls->fd, buf, (size_t)size, 0); } while (n < 0 && errno == EINTR);
    if (n > 0) return (int)n;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return WOLFSSL_CBIO_ERR_WANT_READ;
    return WOLFSSL_CBIO_ERR_GENERAL;
}
static int transmit(WOLFSSL *ssl, char *buf, int size, void *arg)
{
    struct steer_lab_tls *tls = arg;
    ssize_t n;
    (void)ssl;
    do { n = send(tls->fd, buf, (size_t)size, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    if (n > 0) return (int)n;
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return WOLFSSL_CBIO_ERR_GENERAL;
}
void steer_lab_tls_server_free(struct steer_lab_tls_server *s)
{
    if (!s) return;
    lab_venc_clear(s->venc);
    lab_reality_clear(s->reality);
    if (s->ctx) wolfSSL_CTX_free(s->ctx);
    free(s);
}
static struct steer_lab_tls_server *transport_create(const char *cert, const char *key)
{
    struct steer_draft_tls_material m = {0};
    struct steer_lab_tls_server *s = NULL;
    const char *secret = getenv("STEER_LAB_REALITY_KEY");
    const char *id = getenv("STEER_LAB_REALITY_ID"), *sni = getenv("STEER_LAB_REALITY_SNI");
    if (secret || id || sni) {
        if (cert || key || !(s = calloc(1,sizeof *s))) return NULL;
        s->reality = lab_reality_configure(secret,id,sni);
        if (!s->reality) { free(s); return NULL; }
        return s;
    }
    if (!cert && !key && getenv("STEER_LAB_VENC_KEYS")) return calloc(1,sizeof *s);
    if (!cert || !key || steer_draft_tls_material_load(cert, key, &m)) return NULL;
    s = calloc(1, sizeof(*s));
    if (s) s->ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!s || !s->ctx ||
        wolfSSL_CTX_use_certificate_chain_buffer(s->ctx, m.certificate, (long)m.certificate_length) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_buffer(s->ctx, m.private_key, (long)m.private_key_length,
                                          WOLFSSL_FILETYPE_PEM) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_check_private_key(s->ctx) != WOLFSSL_SUCCESS) {
        steer_lab_tls_server_free(s);
        s = NULL;
    } else {
        wolfSSL_CTX_SetIORecv(s->ctx, receive);
        wolfSSL_CTX_SetIOSend(s->ctx, transmit);
    }
    steer_draft_tls_material_clear(&m);
    return s;
}
struct steer_lab_tls_server *steer_lab_tls_server_create(const char *cert, const char *key)
{
    struct steer_lab_tls_server *s = transport_create(cert,key);
    const char *keys = getenv("STEER_LAB_VENC_KEYS"), *mode = getenv("STEER_LAB_VENC_MODE");
    const char *tickets = getenv("STEER_LAB_VENC_TICKETS");
    if (s && (keys || mode || tickets)) {
        if ((tickets && strcmp(tickets,"1")) ||
            !(s->venc = lab_venc_configure(keys,mode,tickets != NULL))) {
            steer_lab_tls_server_free(s);
            return NULL;
        }
    }
    return s;
}
static int protected_io(struct steer_lab_tls *, int, uint8_t *, uint32_t, uint32_t *);
static int raw_io(struct steer_lab_tls *, int, uint8_t *, uint32_t, uint32_t *);
struct steer_lab_tls *steer_lab_tls_open(struct steer_lab_tls_server *s, int fd)
{
    struct steer_lab_tls *tls = calloc(1, sizeof(*tls));
    if (!tls) return NULL;
    tls->fd = fd;
    if (s->venc && !(tls->venc = lab_venc_open(s->venc,tls,
                      s->reality || s->ctx ? protected_io : raw_io))) {
        free(tls); return NULL;
    }
    if (s->reality) {
        tls->reality = lab_reality_open(s->reality,fd);
        if (!tls->reality) { steer_lab_tls_close(tls); return NULL; }
        return tls;
    }
    if (!s->ctx) return tls;
    tls->ssl = wolfSSL_new(s->ctx);
    if (!tls->ssl) { steer_lab_tls_close(tls); return NULL; }
    wolfSSL_SetIOReadCtx(tls->ssl, tls);
    wolfSSL_SetIOWriteCtx(tls->ssl, tls);
    return tls;
}
void steer_lab_tls_close(struct steer_lab_tls *tls)
{
    if (!tls) return;
    if (tls->flow) { steer_wipe(tls->flow,sizeof *tls->flow); free(tls->flow); }
    lab_venc_close(tls->venc);
    lab_reality_close(tls->reality);
    if (tls->ssl) wolfSSL_free(tls->ssl);
    free(tls);
}
int steer_lab_tls_pending(const struct steer_lab_tls *tls)
{
    return tls && tls->ssl && wolfSSL_pending(tls->ssl)>0;
}
int steer_lab_tls_shutdown(struct steer_lab_tls *tls)
{
    if (tls->flow && tls->flow->direct) return 1;
    if (tls->reality) return lab_reality_shutdown(tls->reality);
    if (!tls->ssl) return 1;
    int rc = wolfSSL_shutdown(tls->ssl);
    return rc == WOLFSSL_SUCCESS || rc == WOLFSSL_SHUTDOWN_NOT_DONE;
}
static int protected_io(struct steer_lab_tls *tls, int writing, uint8_t *buf, uint32_t size,
                     uint32_t *interest)
{
    int rc;
    if (tls->reality) return lab_reality_io(tls->reality,writing,buf,size,interest);
    *interest = 0;
    if (size > INT_MAX) return -1;
    if (!tls->accepted) {
        rc = wolfSSL_accept(tls->ssl);
        if (rc != WOLFSSL_SUCCESS) goto status;
        tls->accepted = 1;
    }
    rc = writing ? wolfSSL_write(tls->ssl, buf, (int)size) : wolfSSL_read(tls->ssl, buf, (int)size);
    if (rc > 0) return rc;
status:
    switch (wolfSSL_get_error(tls->ssl, rc)) {
    case WOLFSSL_ERROR_WANT_READ: *interest = EPOLLIN | EPOLLRDHUP; break;
    case WOLFSSL_ERROR_WANT_WRITE: *interest = EPOLLOUT; break;
    case WOLFSSL_ERROR_ZERO_RETURN: if (!writing && tls->accepted) return 0; break;
    }
    return -1;
}

/* Each TLS read yields at most a single record. The caller owns the tail of
 * the VLESS header read. A direct switch occurs only at the end of padding.
 * A mismatched first UUID is a protocol error for this mandatory flow. */
static int unwrap(struct steer_lab_tls *tls, uint8_t *buf, uint32_t *size)
{
    struct vision_flow *f = tls->flow;
    size_t i = 0, used = 0;
    while (i < *size) {
        const uint8_t *data;
        size_t consumed, n;
        if (vision_unwrap(&f->frames,buf+i,*size-i,&consumed,&data,&n) || !consumed ||
            (f->frames.recv_done && !f->frames.recv_uuid_seen)) return 0;
        if (n) memmove(buf+used,data,n);
        used += n; i += consumed;
        if (f->frames.recv_direct && i != *size) return 0;
    }
    size_t take = sizeof f->prefix - f->prefix_n;
    if (take > used) take = used;
    if (take) memcpy(f->prefix+f->prefix_n,buf,take);
    f->prefix_n += take;
    if (f->frames.recv_direct && tls->venc && !lab_venc_switch_read(tls->venc)) return 0;
    *size = (uint32_t)used;
    return 1;
}
int steer_lab_tls_vision(struct steer_lab_tls *tls, const uint8_t uuid[16], uint8_t *buf, uint32_t *n)
{
    if (tls->flow || !(tls->flow = calloc(1,sizeof *tls->flow))) return 0;
    vision_init(&tls->flow->frames,uuid);
    return unwrap(tls,buf,n);
}
static unsigned be16(const uint8_t *b) { return b[0]*256u+b[1]; }

/* Direct is optional. Only select it when a complete inner ServerHello
 * explicitly chooses TLS 1.3. Short/fragmented first reads take END. */
static int server_tls13(const uint8_t *p, size_t n)
{
    if (n < 49 || memcmp(p,"\026\3\3",3) || be16(p+3) > n-5 ||
        p[5] != 2 || p[6] || be16(p+7)+4 != be16(p+3) || p[43] > 32) return 0;
    size_t pos = 44+p[43], end = 5+be16(p+3);
    if (pos+5 > end || be16(p+pos) < 0x1301 || be16(p+pos) > 0x1303 ||
        p[pos+2] || be16(p+pos+3) != end-pos-5) return 0;
    for (pos += 5; pos+4 <= end;) {
        unsigned len = be16(p+pos+2);
        if (len > end-pos-4) return 0;
        if (be16(p+pos) == 43) return len == 2 && be16(p+pos+4) == 0x0304;
        pos += 4+len;
    }
    return 0;
}
static int raw_io(struct steer_lab_tls *tls, int writing, uint8_t *buf, uint32_t size,
                  uint32_t *interest)
{
    ssize_t n;
    *interest = 0;
    do {
        n = writing ? send(tls->fd,buf,size,MSG_NOSIGNAL) : recv(tls->fd,buf,size,0);
    } while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        *interest = writing ? EPOLLOUT : EPOLLIN | EPOLLRDHUP;
    return (int)n;
}
static int payload_io(struct steer_lab_tls *tls, int writing, uint8_t *buf, uint32_t size,
                      uint32_t *interest)
{
    if (tls->venc) return lab_venc_io(tls->venc,writing,buf,size,interest);
    return protected_io(tls,writing,buf,size,interest);
}
int steer_lab_tls_io(struct steer_lab_tls *tls, int writing, uint8_t *buf, uint32_t size,
                     uint32_t *interest)
{
    struct vision_flow *f = tls->flow;
    *interest = 0;
    if (!f) return payload_io(tls,writing,buf,size,interest);
    if (!writing) {
        for (;;) {
            if (f->frames.recv_direct) {
                if (tls->venc) return lab_venc_io(tls->venc,0,buf,size,interest);
                return raw_io(tls,0,buf,size,interest);
            }
            int rc = payload_io(tls,0,buf,size,interest);
            if (rc < 0) return rc;
            if (!rc) return f->frames.recv_done ? 0 : -1;
            uint32_t n = (uint32_t)rc;
            if (!unwrap(tls,buf,&n)) return -1;
            if (n) return (int)n;
        }
    }
    if (!f->header_sent) {
        int rc = payload_io(tls,1,buf,size,interest);
        if (rc == (int)size) f->header_sent = 1;
        return rc;
    }
    if (f->direct) return raw_io(tls,1,buf,size,interest);
    if (!f->wire) {
        if (f->frames.sent_end) return payload_io(tls,1,buf,size,interest);
        f->body = size < 14000 ? size : 14000;
        f->wire = (uint32_t)vision_wrap(&f->frames,buf,f->body,f->out,sizeof f->out);
        if (!f->wire) return -1;
        /* The released encrypted client expects END and encrypted replies. */
        if (!tls->venc && f->prefix_n == 6 && f->prefix[0] == 22 && f->prefix[1] == 3 &&
            f->prefix[5] == 1 && server_tls13(buf,f->body)) {
            f->out[16] = VISION_CMD_DIRECT;
            f->switch_after_write = 1;
        }
    }
    while (f->sent < f->wire) {
        int rc = payload_io(tls,1,f->out+f->sent,f->wire-f->sent,interest);
        if (rc <= 0) return -1;
        f->sent += (uint32_t)rc;
    }
    f->wire = f->sent = 0;
    f->direct = f->switch_after_write;
    return (int)f->body;
}
