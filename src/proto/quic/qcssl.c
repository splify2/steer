/* TLS 1.3 для QUIC поверх wolfSSL — см. qcssl.h (зачем отдельный файл и почему void *). */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdio.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include <wolfssl/ssl.h>
#ifdef STEER_WOLFSSL_SERVER
#include "steer_init.h"
#endif
#include <wolfssl/quic.h>
#include <wolfssl/wolfcrypt/sha256.h>
#ifndef STEER_XS_TCP_ONLY
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_wolfssl.h>

#include "qcssl.h"
#endif
#include "tlsstream.h"
#include "certverify.h"

/* Потолок размера файла корней — то же рассуждение, что у certverify.c (roots_load): путь может
 * оказаться /dev/zero, и «прочесть всё» не должно значить «съесть память роутера». ca-bundle весит
 * около 200 КБ. */
#define QCSSL_ROOTS_MAX (1024 * 1024)

static unsigned char *read_file(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    /* У обычного файла известен размер. Лишний байт обнаружит рост
     * между fstat и чтением. Для потока действует прежний потолок. */
    struct stat st;
    size_t size = QCSSL_ROOTS_MAX;
    int known = !fstat(fileno(f), &st) && S_ISREG(st.st_mode) && st.st_size > 0;
    if (known) {
        if (st.st_size > QCSSL_ROOTS_MAX) { fclose(f); return NULL; }
        size = (size_t)st.st_size;
    }
    unsigned char *buf = malloc(size + 1);
    if (!buf) { fclose(f); return NULL; }
    size_t got = fread(buf, 1, size + 1, f);
    int failed = ferror(f);
    if (fclose(f) || failed || !got || got > size || (known && got != size)) {
        free(buf);
        return NULL;
    }
    *n = got;
    return buf;
}

#ifndef STEER_XS_TCP_ONLY
void *qcssl_ctx_client(int insecure, const uint8_t *ca_pem, size_t ca_pem_n, const char *ca_file) {
#ifdef STEER_WOLFSSL_SERVER
    if (wolfSSL_steer_init() != 0) return NULL;
#endif
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx) return NULL;
    /* Версии, билеты сессии и кодовая точка параметров транспорта выставляет ngtcp2. */
    if (ngtcp2_crypto_wolfssl_configure_client_context(ctx) != 0) goto fail;
    if (insecure) {
        wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_NONE, NULL);
        return ctx;
    }
    unsigned char *own = NULL;
    if (!ca_pem) {
        size_t n = 0;
        own = read_file(ca_file && ca_file[0] ? ca_file : CERTV_DEFAULT_ROOTS, &n);
        if (!own) goto fail;              /* нет хранилища корней: проверить нечем — отказ, а не «без проверки» */
        ca_pem = own;
        ca_pem_n = n;
    }
    int rc = wolfSSL_CTX_load_verify_buffer(ctx, ca_pem, (long)ca_pem_n, WOLFSSL_FILETYPE_PEM);
    free(own);
    if (rc != WOLFSSL_SUCCESS) goto fail;
    wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);
    return ctx;
fail:
    wolfSSL_CTX_free(ctx);
    return NULL;
}

#if defined(QC_WITH_SERVER) || defined(QC_WITH_ENDPOINT)
#if (defined(__unix__) || defined(__linux__)) && (!defined(STEER_WOLFSSL_POSIX_TIME_SAFE) || STEER_WOLFSSL_POSIX_TIME_SAFE != 1)
#error "QUIC POSIX server requires rebuilt recipe-verified thread-safe date profile"
#endif
#ifndef WOLFSSL_VALIDATE_ECC_IMPORT
#error "QUIC server requires wolfSSL server profile with WOLFSSL_VALIDATE_ECC_IMPORT"
#endif
void *qcssl_ctx_server(const uint8_t *cert_der, size_t cert_n, const uint8_t *key_der, size_t key_n) {
    if (wolfSSL_steer_init() != 0) return NULL;
    WOLFSSL_CTX *ctx = wolfSSL_CTX_new(wolfTLSv1_3_server_method());
    if (!ctx) return NULL;
    int cert_pem=cert_n>=11&&!memcmp(cert_der,"-----BEGIN ",11);
    int key_pem=key_n>=11&&!memcmp(key_der,"-----BEGIN ",11);
    int certificate=cert_pem?wolfSSL_CTX_use_certificate_chain_buffer_format(ctx,cert_der,(long)cert_n,WOLFSSL_FILETYPE_PEM):
        wolfSSL_CTX_use_certificate_buffer(ctx,cert_der,(long)cert_n,WOLFSSL_FILETYPE_ASN1);
    if (ngtcp2_crypto_wolfssl_configure_server_context(ctx) != 0 ||
        certificate != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_buffer(ctx, key_der, (long)key_n,key_pem?WOLFSSL_FILETYPE_PEM:WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_check_private_key(ctx)!=WOLFSSL_SUCCESS) {
        wolfSSL_CTX_free(ctx);
        return NULL;
    }
    /* This server endpoint does not admit replayable 0-RTT application data.
     * wolfSSL's success convention depends on its OpenSSL compatibility flag. */
    {
        int result = wolfSSL_CTX_set_max_early_data(ctx, 0);
        if (result != 0 && result != WOLFSSL_SUCCESS) {
            wolfSSL_CTX_free(ctx);
            return NULL;
        }
    }
    return ctx;
}
int qcssl_material_sha256(const uint8_t *data,size_t length,uint8_t out[32]) {
    return data&&length<=UINT32_MAX&&wc_Sha256Hash(data,(word32)length,out)==0?0:-1;
}
#endif

/* Новый билет: DER-запись сессии — обёртке (qc_session_new). Возврат 0: сессию колбэк себе не забирает,
 * wolfSSL освободит её сам. Соединение находится по прикладным данным — там conn_ref (qcssl_new). */
static int on_new_session(WOLFSSL *ssl, WOLFSSL_SESSION *sess) {
    ngtcp2_crypto_conn_ref *ref = wolfSSL_get_app_data(ssl);
    if (!ref || !ref->user_data) return 0;
    int n = wolfSSL_i2d_SSL_SESSION(sess, NULL);
    if (n <= 0 || n > 8192) return 0;                  /* билет DoQ — сотни байт; больше — не наш случай */
    unsigned char *buf = malloc((size_t)n), *p = buf;
    if (!buf) return 0;
    if (wolfSSL_i2d_SSL_SESSION(sess, &p) == n) qc_session_new(ref->user_data, buf, (size_t)n);
    free(buf);
    return 0;
}

void qcssl_ctx_sessions(void *ctx) {
    wolfSSL_CTX_UseSessionTicket(ctx);
    wolfSSL_CTX_sess_set_new_cb(ctx, on_new_session);
}

int qcssl_set_session(void *ssl, const uint8_t *der, size_t n) {
    const unsigned char *p = der;
    WOLFSSL_SESSION *s = wolfSSL_d2i_SSL_SESSION(NULL, &p, (long)n);
    if (!s) return -1;
    int ok = wolfSSL_set_session(ssl, s) == WOLFSSL_SUCCESS;
    int early = ok && wolfSSL_SESSION_get_max_early_data(s) != 0;
    wolfSSL_SESSION_free(s);
    if (!ok) return -1;
    if (early) wolfSSL_set_quic_early_data_enabled(ssl, 1);
    return early ? 1 : 0;
}

int qcssl_early_accepted(void *ssl) {
    return wolfSSL_get_early_data_status(ssl) == WOLFSSL_EARLY_DATA_ACCEPTED;
}

void qcssl_ctx_free(void *ctx) {
    if (ctx) wolfSSL_CTX_free(ctx);
}

#endif
void *qcssl_new(void *ctx, void *conn_ref, const char *sni, const char *alpn, int server, int verify_name) {
    WOLFSSL *ssl = wolfSSL_new(ctx);
    if (!ssl) return NULL;
    wolfSSL_set_app_data(ssl, conn_ref);
    if (server) wolfSSL_set_accept_state(ssl); else wolfSSL_set_connect_state(ssl);
    if (alpn && alpn[0]) {
        /* Несовпадение ALPN — отказ рукопожатия (как у настоящих серверов), а не «ну ладно». */
        if (wolfSSL_UseALPN(ssl, (char *)alpn, (unsigned)strlen(alpn), WOLFSSL_ALPN_FAILED_ON_MISMATCH) != WOLFSSL_SUCCESS)
            goto fail;
    }
    if (!server && sni && sni[0]) {
        /* Адрес вместо имени (sni=31.76.69.65 у узлов Xray с сертификатом на IP): SNI не уходит
         * вовсе — RFC 6066 запрещает в нём адрес, так же поступают Go и Xray, — а сертификат
         * сверяется с SAN IP. Прежде адрес шёл в SNI и в проверку ДОМЕННОГО имени, wolfSSL
         * отказывал, и соединение не открывалось ещё до первого пакета («QUIC не открылся (-4)»). */
        unsigned char ip[16];
        if (inet_pton(AF_INET, sni, ip) == 1 || inet_pton(AF_INET6, sni, ip) == 1) {
            if (verify_name && wolfSSL_check_ip_address(ssl, sni) != WOLFSSL_SUCCESS)
                goto fail;
        } else {
            if (wolfSSL_UseSNI(ssl, WOLFSSL_SNI_HOST_NAME, sni, (unsigned short)strlen(sni)) != WOLFSSL_SUCCESS)
                goto fail;
            if (verify_name && wolfSSL_check_domain_name(ssl, sni) != WOLFSSL_SUCCESS)
                goto fail;
        }
    }
    return ssl;
fail:
    wolfSSL_free(ssl);
    return NULL;
}

#ifndef STEER_XS_TCP_ONLY
int qcssl_peer_sha256(void *ssl, uint8_t out[32]) {
    WOLFSSL_X509 *x = wolfSSL_get_peer_certificate(ssl);
    if (!x) return -1;
    int len = 0;
    const unsigned char *der = wolfSSL_X509_get_der(x, &len);
    int rc = -1;
    if (der && len > 0 && wc_Sha256Hash(der, (word32)len, out) == 0) rc = 0;
    wolfSSL_X509_free(x);
    return rc;
}

int qcssl_peer_der(void *ssl, uint8_t *out, size_t cap) {
    WOLFSSL_X509 *x = wolfSSL_get_peer_certificate(ssl);
    if (!x) return -1;
    int len = 0;
    const unsigned char *der = wolfSSL_X509_get_der(x, &len);
    int rc = -1;
    if (der && len > 0 && (size_t)len <= cap) { memcpy(out, der, (size_t)len); rc = len; }
    wolfSSL_X509_free(x);
    return rc;
}

int qcssl_ctx_client_cert(void *ctx, const uint8_t *cert, size_t cert_n, const uint8_t *key, size_t key_n) {
    if (wolfSSL_CTX_use_certificate_buffer(ctx, cert, (long)cert_n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_buffer(ctx, key, (long)key_n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS)
        return -1;
    return 0;
}

void qcssl_free(void *ssl) {
    if (ssl) wolfSSL_free(ssl);
}

#endif

/* Сетевой TLS для потока xsteer. Тот же разбор SAN и доверие ровно
 * одному корню, что у QUIC. Все обращения к сессии из одного потока. */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

struct tcp_tls {
    WOLFSSL *ssl;
    int net, app;
};

static int tls_recv(WOLFSSL *ssl, char *buf, int n, void *io) {
    (void)ssl;
    int rc;
    do rc = recv(*(int *)io, buf, n, MSG_DONTWAIT); while (rc < 0 && errno == EINTR);
    if (!rc) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return WOLFSSL_CBIO_ERR_WANT_READ;
    return rc < 0 ? WOLFSSL_CBIO_ERR_GENERAL : rc;
}
static int tls_send(WOLFSSL *ssl, char *buf, int n, void *io) {
    (void)ssl;
    int rc;
    do rc = send(*(int *)io, buf, n, MSG_DONTWAIT|MSG_NOSIGNAL); while (rc < 0 && errno == EINTR);
    if (rc < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return WOLFSSL_CBIO_ERR_WANT_WRITE;
    return rc < 0 ? WOLFSSL_CBIO_ERR_GENERAL : rc;
}
static short tls_wait(WOLFSSL *ssl, int rc) {
    int e = wolfSSL_get_error(ssl, rc);
    return e == WOLFSSL_ERROR_WANT_READ ? POLLIN : e == WOLFSSL_ERROR_WANT_WRITE ? POLLOUT : 0;
}
static void tls_done(struct tcp_tls *t) {
    if (t->ssl) wolfSSL_free(t->ssl);
    close(t->net);
    if (t->app >= 0) close(t->app);
    free(t);
}
static void *tls_copy(void *arg) {
    struct tcp_tls *t = arg;
    unsigned char up[16384], down[16384];
    int un=0, dn=0, off=0;
    short read_wait=POLLIN, write_wait=POLLOUT;
    for (;;) {
        struct pollfd f[2] = {
            { .fd=t->net, .events=(dn ? 0 : read_wait) | (un ? write_wait : 0) },
            { .fd=t->app, .events=(un ? 0 : POLLIN) | (dn ? POLLOUT : 0) }
        };
        int pending = !dn && wolfSSL_pending(t->ssl);
        if (poll(f,2,pending ? 0 : -1)<0) {
            if (errno==EINTR) continue;
            break;
        }
        if ((f[0].revents|f[1].revents)&(POLLERR|POLLNVAL)) break;
        if (!un && (f[1].revents & (POLLIN|POLLHUP))) {
            do un=recv(t->app,up,sizeof up,0); while (un<0 && errno==EINTR);
            if (un<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) un=0;
            else if (un<=0) break;
            else f[0].revents|=POLLOUT; /* первая попытка на неблокирующем fd */
        }
        if (un && (f[0].revents & write_wait)) {
            int rc=wolfSSL_write(t->ssl,up,un);
            if (rc>0) {
                un-=rc;
                if (un) memmove(up,up+rc,un);
                write_wait=POLLOUT;
            } else if (!(write_wait=tls_wait(t->ssl,rc))) break;
        }
        if (!dn && (pending || (f[0].revents & (read_wait|POLLHUP)))) {
            int rc=wolfSSL_read(t->ssl,down,sizeof down);
            if (rc>0) { dn=rc; off=0; read_wait=POLLIN; f[1].revents|=POLLOUT; }
            else if (!(read_wait=tls_wait(t->ssl,rc))) break;
        }
        if (dn && (f[1].revents & POLLOUT)) {
            int rc;
            do rc=send(t->app,down+off,dn,MSG_NOSIGNAL); while (rc<0 && errno==EINTR);
            if (rc<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) rc=0;
            else if (rc<=0) break;
            dn-=rc;
            off+=rc;
        }
        if (f[1].revents&POLLHUP) break;
    }
    tls_done(t);
    return NULL;
}
static long long tls_msec(void) {
    struct timespec tv;
    clock_gettime(CLOCK_MONOTONIC,&tv);
    return (long long)tv.tv_sec*1000 + tv.tv_nsec/1000000;
}
int qcssl_tcp(int fd, const char *name, const char *alpn, const char *pem, const char *file) {
    struct tcp_tls *t=calloc(1,sizeof *t);
    if (!t) { close(fd); return -1; }
    t->net=fd;
    t->app=-1;
    WOLFSSL_CTX *ctx=wolfSSL_CTX_new(wolfTLSv1_3_client_method());
    if (!ctx || !name || !*name || !alpn || !*alpn) goto fail;
    wolfSSL_CTX_SetIORecv(ctx,tls_recv);
    wolfSSL_CTX_SetIOSend(ctx,tls_send);
    wolfSSL_CTX_set_verify(ctx,WOLFSSL_VERIFY_PEER,NULL);
    size_t size = pem ? strlen(pem) : 0;
    unsigned char *roots = pem ? NULL : read_file(file && *file ? file : CERTV_DEFAULT_ROOTS, &size);
    int trusted = (pem || roots) && wolfSSL_CTX_load_verify_buffer(ctx,
        pem ? (const unsigned char *)pem : roots, (long)size, WOLFSSL_FILETYPE_PEM)==WOLFSSL_SUCCESS;
    free(roots);
    if (!trusted) goto fail;
    t->ssl=qcssl_new(ctx,NULL,name,alpn,0,1);
    if (!t->ssl) goto fail;
    wolfSSL_SetIOReadCtx(t->ssl,&t->net);
    wolfSSL_SetIOWriteCtx(t->ssl,&t->net);
    long long end=tls_msec()+5000;
    int rc;
    while ((rc=wolfSSL_connect(t->ssl))!=WOLFSSL_SUCCESS) {
        struct pollfd f={.fd=fd,.events=tls_wait(t->ssl,rc)};
        long long remain=end-tls_msec();
        if (!f.events || remain<=0) goto fail;
        int ready=poll(&f,1,(int)remain);
        if (ready<0 && errno==EINTR) continue;
        if (ready<=0) goto fail;
    }
    char *proto=NULL;
    unsigned short len=0;
    if (wolfSSL_ALPN_GetProtocol(t->ssl,&proto,&len)!=WOLFSSL_SUCCESS ||
        len!=strlen(alpn) || memcmp(proto,alpn,len)) goto fail;
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pair)) goto fail;
    t->app=pair[1];
    pthread_t thread;
    if (pthread_create(&thread,NULL,tls_copy,t)) { close(pair[0]); goto fail; }
    pthread_detach(thread);
    wolfSSL_CTX_free(ctx);
    return pair[0];
fail:
    if (ctx) wolfSSL_CTX_free(ctx);
    tls_done(t);
    return -1;
}
