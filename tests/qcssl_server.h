/* Место сервера TLS в сборках стендов (QC_WITH_SERVER): чем qcssl.c подменяет своего клиента, когда соединение
 * серверное. Первое поле контекста и соединения — указатель на эту таблицу. Реализация — qcssl_server.c. */
#ifndef STEER_QCSSL_SERVER_H
#define STEER_QCSSL_SERVER_H
#include <ngtcp2/ngtcp2_crypto.h>
struct qcssl_server {
    void  (*ctx_free)(void *ctx);
    void *(*open)(void *ctx, void *conn_ref, const char *alpn);
    void  (*free)(void *ssl);
    unsigned (*suite)(void *ssl);
    int   (*crypto_data)(void *ssl, ngtcp2_conn *conn, ngtcp2_encryption_level level, const uint8_t *d, size_t n);
    const uint8_t *(*peer_transport)(void *ssl, size_t *n);
    int   (*set_transport)(void *ssl, const uint8_t *p, size_t n);
};
#endif
