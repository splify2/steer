/* SPDX-License-Identifier: GPL-3.0-only */
#include "lab_tls.h"
#include "lab_reality.h"
#include "inbound_tls.h"
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <wolfssl/ssl.h>

struct steer_lab_tls_server { WOLFSSL_CTX *ctx; struct lab_reality_config *reality; };
struct steer_lab_tls { WOLFSSL *ssl; struct lab_reality *reality; int fd, accepted; };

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
    if (s) { lab_reality_clear(s->reality); if (s->ctx) wolfSSL_CTX_free(s->ctx); free(s); }
}
struct steer_lab_tls_server *steer_lab_tls_server_create(const char *cert, const char *key)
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
struct steer_lab_tls *steer_lab_tls_open(struct steer_lab_tls_server *s, int fd)
{
    struct steer_lab_tls *tls = calloc(1, sizeof(*tls));
    if (!tls) return NULL;
    if (s->reality) {
        tls->reality = lab_reality_open(s->reality,fd);
        if (!tls->reality) { free(tls); return NULL; }
        return tls;
    }
    tls->ssl = wolfSSL_new(s->ctx);
    if (!tls->ssl) { free(tls); return NULL; }
    tls->fd = fd;
    wolfSSL_SetIOReadCtx(tls->ssl, tls);
    wolfSSL_SetIOWriteCtx(tls->ssl, tls);
    return tls;
}
void steer_lab_tls_close(struct steer_lab_tls *tls)
{
    if (tls) { lab_reality_close(tls->reality); if (tls->ssl) wolfSSL_free(tls->ssl); free(tls); }
}
int steer_lab_tls_shutdown(struct steer_lab_tls *tls)
{
    if (tls->reality) return lab_reality_shutdown(tls->reality);
    int rc = wolfSSL_shutdown(tls->ssl);
    return rc == WOLFSSL_SUCCESS || rc == WOLFSSL_SHUTDOWN_NOT_DONE;
}
int steer_lab_tls_io(struct steer_lab_tls *tls, int writing, uint8_t *buf, uint32_t size,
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
