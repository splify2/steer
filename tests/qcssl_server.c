/* Сервер TLS 1.3 для стендов QUIC — на wolfSSL. Своего сервера в steer нет, а чужая реализация на другом конце и
 * нужна: клиент, проверенный только самим собой, не проверен. Половина на wolfSSL повторяет crypto/wolfssl/wolfssl.c
 * из ngtcp2 (MIT); шифры пакетов у обеих сторон — src/proto/quic/qccrypto.c.
 *
 * Собирается с ключами архива build/wolfssl (…cflags) и STEER_WOLFSSL_SERVER. */
#include <stdlib.h>
#include <string.h>
#include <wolfssl/ssl.h>
#include <wolfssl/quic.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include "qcssl.h"
#include "qcssl_server.h"

struct sctx { const struct qcssl_server *ops; WOLFSSL_CTX *w; };
struct sconn { const struct qcssl_server *ops; WOLFSSL *w; ngtcp2_crypto_conn_ref *ref; };

static ngtcp2_encryption_level level_of(WOLFSSL_ENCRYPTION_LEVEL l) {
    return l == wolfssl_encryption_initial ? NGTCP2_ENCRYPTION_LEVEL_INITIAL :
           l == wolfssl_encryption_early_data ? NGTCP2_ENCRYPTION_LEVEL_0RTT :
           l == wolfssl_encryption_handshake ? NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE : NGTCP2_ENCRYPTION_LEVEL_1RTT;
}
static ngtcp2_conn *conn_of(WOLFSSL *w) {
    ngtcp2_crypto_conn_ref *ref = wolfSSL_get_app_data(w);
    return ref->get_conn(ref);
}
static int on_secrets(WOLFSSL *w, WOLFSSL_ENCRYPTION_LEVEL l, const uint8_t *rx, const uint8_t *tx, size_t n) {
    ngtcp2_conn *c = conn_of(w);
    if (rx && ngtcp2_crypto_derive_and_install_rx_key(c, NULL, NULL, NULL, level_of(l), rx, n)) return 0;
    if (tx && ngtcp2_crypto_derive_and_install_tx_key(c, NULL, NULL, NULL, level_of(l), tx, n)) return 0;
    return 1;
}
static int on_data(WOLFSSL *w, WOLFSSL_ENCRYPTION_LEVEL l, const uint8_t *d, size_t n) {
    ngtcp2_conn *c = conn_of(w);
    const int rv = ngtcp2_conn_submit_crypto_data(c, level_of(l), d, n);
    if (rv) ngtcp2_conn_set_tls_error(c, rv);
    return !rv;
}
static int on_flush(WOLFSSL *w) { (void)w; return 1; }
static int on_alert(WOLFSSL *w, WOLFSSL_ENCRYPTION_LEVEL l, uint8_t alert) {
    (void)l;
    ngtcp2_conn_set_tls_alert(conn_of(w), alert);
    return 1;
}
static WOLFSSL_QUIC_METHOD METHOD = { on_secrets, on_data, on_flush, on_alert };

static void s_ctx_free(void *ctx) {
    wolfSSL_CTX_free(((struct sctx *)ctx)->w);
    free(ctx);
}
static void s_free(void *ssl) {
    wolfSSL_free(((struct sconn *)ssl)->w);
    free(ssl);
}
static void *s_open(void *ctx, void *ref, const char *alpn) {
    struct sctx *c = ctx;
    struct sconn *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    s->ops = c->ops;
    if (!(s->w = wolfSSL_new(c->w))) { free(s); return NULL; }
    wolfSSL_set_app_data(s->w, ref);
    wolfSSL_set_accept_state(s->w);
    if (alpn && *alpn && wolfSSL_UseALPN(s->w, (char *)alpn, (unsigned)strlen(alpn), WOLFSSL_ALPN_FAILED_ON_MISMATCH) != WOLFSSL_SUCCESS) {
        s_free(s);
        return NULL;
    }
    return s;
}
static unsigned s_suite(void *ssl) {
    const WOLFSSL_EVP_CIPHER *a = wolfSSL_quic_get_aead(((struct sconn *)ssl)->w);
    if (!a) return 0;
    return wolfSSL_quic_aead_is_chacha20(a) ? 0x1303 : wolfSSL_EVP_Cipher_key_length(a) == 32 ? 0x1302 : 0x1301;
}
static int s_crypto_data(void *ssl, ngtcp2_conn *conn, ngtcp2_encryption_level level, const uint8_t *d, size_t n) {
    WOLFSSL *w = ((struct sconn *)ssl)->w;
    const WOLFSSL_ENCRYPTION_LEVEL l = level == NGTCP2_ENCRYPTION_LEVEL_INITIAL ? wolfssl_encryption_initial :
        level == NGTCP2_ENCRYPTION_LEVEL_0RTT ? wolfssl_encryption_early_data :
        level == NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE ? wolfssl_encryption_handshake : wolfssl_encryption_application;
    int rv;
    if (n && wolfSSL_provide_quic_data(w, l, d, n) != WOLFSSL_SUCCESS) return -1;
    if (!ngtcp2_conn_get_handshake_completed2(conn)) {
        if ((rv = wolfSSL_quic_do_handshake(w)) <= 0) {
            const int e = wolfSSL_get_error(w, rv);
            return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : -1;
        }
        ngtcp2_conn_tls_handshake_completed(conn);
    }
    if ((rv = wolfSSL_process_quic_post_handshake(w)) == 1) return 0;
    const int e = wolfSSL_get_error(w, rv);
    return e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE ? 0 : -1;
}
static const uint8_t *s_peer_transport(void *ssl, size_t *n) {
    const uint8_t *p = NULL;
    wolfSSL_get_peer_quic_transport_params(((struct sconn *)ssl)->w, &p, n);
    return p;
}
static int s_set_transport(void *ssl, const uint8_t *p, size_t n) {
    return wolfSSL_set_quic_transport_params(((struct sconn *)ssl)->w, p, n) == WOLFSSL_SUCCESS ? 0 : -1;
}
static const struct qcssl_server OPS = { s_ctx_free, s_open, s_free, s_suite, s_crypto_data, s_peer_transport, s_set_transport };

void *qcssl_ctx_server(const uint8_t *cert, size_t cert_n, const uint8_t *key, size_t key_n) {
    struct sctx *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->ops = &OPS;
    if (!(c->w = wolfSSL_CTX_new(wolfTLSv1_3_server_method()))) { free(c); return NULL; }
    wolfSSL_CTX_set_min_proto_version(c->w, TLS1_3_VERSION);
    wolfSSL_CTX_set_max_proto_version(c->w, TLS1_3_VERSION);
    wolfSSL_CTX_set_quic_method(c->w, &METHOD);
    if (wolfSSL_CTX_use_certificate_buffer(c->w, cert, (long)cert_n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS ||
        wolfSSL_CTX_use_PrivateKey_buffer(c->w, key, (long)key_n, WOLFSSL_FILETYPE_ASN1) != WOLFSSL_SUCCESS) {
        s_ctx_free(c);
        return NULL;
    }
    return c;
}
