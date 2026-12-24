/* TLS 1.3 для QUIC — договор в qcssl.h. Здесь только стыковка: tlsc отдаёт сообщения и секреты, ngtcp2 возит их
 * в кадрах CRYPTO и ставит ключи уровней. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <stdlib.h>
#include <string.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include "shared.h"
#include "certverify.h"
#include "qccrypto.h"
#include "qcssl.h"
#include "tlsc.h"
#include "tlsroots.h"
#ifdef QC_WITH_SERVER
#include "qcssl_server.h"
#endif

struct qcssl_ctx {
#ifdef QC_WITH_SERVER
    const struct qcssl_server *server;          /* первым полем: по нему узнаётся контекст стенда */
#endif
    struct cr_roots *roots;                     /* NULL — insecure */
    unsigned char *cert;
    size_t cert_n;
    unsigned char key[32], tickets;
};
struct qcssl {
#ifdef QC_WITH_SERVER
    const struct qcssl_server *server;
#endif
    struct tlsc *t;
    ngtcp2_crypto_conn_ref *ref;
};
#ifdef QC_WITH_SERVER
#define SERVER(p) ((p) ? *(const struct qcssl_server *const *)(p) : NULL)
#endif

void *qcssl_ctx_client(int insecure, const uint8_t *ca_pem, size_t ca_pem_n, const char *ca_file) {
    struct qcssl_ctx *c = calloc(1, sizeof *c);
    if (!c || insecure) return c;
    c->roots = ca_pem ? cr_roots_pem(ca_pem, ca_pem_n) : tls_roots_file(ca_file);
    if (c->roots) return c;                     /* нет корней: проверить нечем — отказ, а не «без проверки» */
    free(c);
    return NULL;
}
void qcssl_ctx_free(void *ctx) {
    struct qcssl_ctx *c = ctx;
    if (!c) return;
#ifdef QC_WITH_SERVER
    if (c->server) { c->server->ctx_free(ctx); return; }
#endif
    tls_roots_release(c->roots);
    free(c->cert);
    cr_wipe(c, sizeof *c);
    free(c);
}
void qcssl_ctx_sessions(void *ctx) { ((struct qcssl_ctx *)ctx)->tickets = 1; }

/* Закрытый ключ из ECPrivateKey (RFC 5915): SEQUENCE { INTEGER 1, OCTET STRING, … }. */
static int sec1_key(const uint8_t *d, size_t n, unsigned char out[32]) {
    if (n < 7 + 32 || d[0] != 0x30 || d[1] & 0x80 || d[1] != n - 2 || memcmp(d + 2, "\2\1\1\4\x20", 5)) return -1;
    unsigned char pub[65];
    memcpy(out, d + 7, 32);
    return cr_ec_public(CR_P256, out, pub);     /* скаляр в [1, n) */
}
int qcssl_ctx_client_cert(void *ctx, const uint8_t *cert, size_t cert_n, const uint8_t *key, size_t key_n) {
    struct qcssl_ctx *c = ctx;
    struct cr_key k;
    if (cr_x509_key(&k, cert, cert_n) || k.type != CR_KEY_EC || k.curve != CR_P256 || sec1_key(key, key_n, c->key)) return -1;
    unsigned char *p = malloc(cert_n);
    if (!p) return -1;
    memcpy(p, cert, cert_n);
    free(c->cert);
    c->cert = p;
    c->cert_n = cert_n;
    return 0;
}

/* ---- tlsc → ngtcp2 -------------------------------------------------------------------------------- */

static ngtcp2_encryption_level level_of(enum tlsc_level l) {
    return l == TLSC_INITIAL ? NGTCP2_ENCRYPTION_LEVEL_INITIAL : l == TLSC_EARLY ? NGTCP2_ENCRYPTION_LEVEL_0RTT :
           l == TLSC_HANDSHAKE ? NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE : NGTCP2_ENCRYPTION_LEVEL_1RTT;
}
static int on_secret(void *user, enum tlsc_level level, int tx, const unsigned char *secret, size_t n) {
    struct qcssl *s = user;
    ngtcp2_conn *conn = s->ref->get_conn(s->ref);
    return (tx ? ngtcp2_crypto_derive_and_install_tx_key : ngtcp2_crypto_derive_and_install_rx_key)(
        conn, NULL, NULL, NULL, level_of(level), secret, n);
}
static int on_send(void *user, enum tlsc_level level, const unsigned char *msg, size_t n) {
    struct qcssl *s = user;
    ngtcp2_conn *conn = s->ref->get_conn(s->ref);
    const int rv = ngtcp2_conn_submit_crypto_data(conn, level_of(level), msg, n);
    if (rv) ngtcp2_conn_set_tls_error(conn, rv);
    return rv;
}
static void on_ticket(void *user, const unsigned char *rec, size_t n) {
    struct qcssl *s = user;
    if (s->ref->user_data) qc_session_new(s->ref->user_data, rec, n);
}
static const struct tlsc_ops OPS = { on_secret, on_send, on_ticket };

/* ---- соединение ---------------------------------------------------------------------------------- */

void *qcssl_new(void *ctx, void *conn_ref, const char *sni, const char *alpn, int server, int verify_name) {
    const struct qcssl_ctx *c = ctx;
#ifdef QC_WITH_SERVER
    if (c->server) return c->server->open(ctx, conn_ref, alpn);
#endif
    if (server || (c->roots && !verify_name)) return NULL;
    struct qcssl *s = calloc(1, sizeof *s);
    if (!s) return NULL;
    const struct tlsc_conf cf = { .roots = c->roots, .host = sni, .alpn = alpn, .cert = c->cert, .cert_n = c->cert_n,
                                  .key = c->key, .quic = 1, .tickets = c->tickets };
    s->ref = conn_ref;
    if (!(s->t = tlsc_new(&cf, &OPS, s))) { free(s); return NULL; }
    return s;
}
void qcssl_free(void *ssl) {
    struct qcssl *s = ssl;
    if (!s) return;
#ifdef QC_WITH_SERVER
    if (s->server) { s->server->free(ssl); return; }
#endif
    tlsc_free(s->t);
    free(s);
}
int qcssl_peer_sha256(void *ssl, uint8_t out[32]) { return tlsc_peer_sha256(((struct qcssl *)ssl)->t, out); }
int qcssl_peer_der(void *ssl, uint8_t *out, size_t cap) {
    size_t n;
    const unsigned char *der = tlsc_peer_cert(((struct qcssl *)ssl)->t, &n);
    if (!der || n > cap) return -1;
    memcpy(out, der, n);
    return (int)n;
}
const char *qcssl_why(void *ssl) {
#ifdef QC_WITH_SERVER
    if (SERVER(ssl)) return NULL;
#endif
    return ssl ? tlsc_why(((struct qcssl *)ssl)->t) : NULL;
}
int qcssl_set_session(void *ssl, const uint8_t *rec, size_t n) { return tlsc_resume(((struct qcssl *)ssl)->t, rec, n); }
int qcssl_early_accepted(void *ssl) { return tlsc_early_accepted(((struct qcssl *)ssl)->t); }

/* ---- ngtcp2 → tlsc -------------------------------------------------------------------------------- */

int ngtcp2_crypto_read_write_crypto_data(ngtcp2_conn *conn, ngtcp2_encryption_level level, const uint8_t *d, size_t n) {
    struct qcssl *s = ngtcp2_conn_get_tls_native_handle2(conn);
#ifdef QC_WITH_SERVER
    if (s->server) return s->server->crypto_data(s, conn, level, d, n);
#endif
    const int done = tlsc_done(s->t);
    const enum tlsc_level l = level == NGTCP2_ENCRYPTION_LEVEL_INITIAL ? TLSC_INITIAL :
                              level == NGTCP2_ENCRYPTION_LEVEL_HANDSHAKE ? TLSC_HANDSHAKE : TLSC_APP;
    if (tlsc_started(s->t) ? tlsc_input(s->t, l, d, n) : tlsc_start(s->t)) {
        ngtcp2_conn_set_tls_alert(conn, tlsc_alert(s->t));
        return -1;
    }
    if (!done && tlsc_done(s->t)) ngtcp2_conn_tls_handshake_completed(conn);
    return 0;
}

static unsigned suite_of(struct qcssl *s) {
#ifdef QC_WITH_SERVER
    if (s->server) return s->server->suite(s);
#endif
    return tlsc_suite(s->t);
}
ngtcp2_crypto_ctx *ngtcp2_crypto_ctx_tls(ngtcp2_crypto_ctx *ctx, void *tls) { return qccrypto_suite(ctx, suite_of(tls)); }
ngtcp2_crypto_ctx *ngtcp2_crypto_ctx_tls_early(ngtcp2_crypto_ctx *ctx, void *tls) { return qccrypto_suite(ctx, suite_of(tls)); }

int ngtcp2_crypto_set_remote_transport_params(ngtcp2_conn *conn, void *tls) {
    struct qcssl *s = tls;
    const uint8_t *p;
    size_t n;
#ifdef QC_WITH_SERVER
    if (s->server) p = s->server->peer_transport(s, &n);
    else
#endif
    p = tlsc_peer_transport(s->t, &n);
    const int rv = ngtcp2_conn_decode_and_set_remote_transport_params(conn, p, n);
    if (rv) ngtcp2_conn_set_tls_error(conn, rv);
    return rv ? -1 : 0;
}
int ngtcp2_crypto_set_local_transport_params(void *tls, const uint8_t *p, size_t n) {
    struct qcssl *s = tls;
#ifdef QC_WITH_SERVER
    if (s->server) return s->server->set_transport(s, p, n);
#endif
    return tlsc_set_transport(s->t, p, n);
}
