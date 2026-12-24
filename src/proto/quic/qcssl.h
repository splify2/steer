/* TLS 1.3 для QUIC: свой клиент (src/proto/tls/tlsc.h), подключённый к ngtcp2.
 *
 * ЗАЧЕМ ШОВ. quic.c ведёт сокет, потоки и таймеры и о TLS знает только эти функции; ngtcp2 зовёт TLS через
 * функции ngtcp2_crypto_* (qcssl.c — кадры CRYPTO и параметры транспорта, qccrypto.c — шифры). Указатели — void *:
 * стенды ставят на то же место сервер TLS из tests/qcssl_server.c (ключ QC_WITH_SERVER), и ни quic.c, ни ngtcp2
 * разницы не видят. Сервера TLS в поставке нет. */
#ifndef STEER_QCSSL_H
#define STEER_QCSSL_H
#include <stddef.h>
#include <stdint.h>

/* Клиентский контекст. insecure — не проверять сертификат; иначе корни из ca_pem либо из ca_file
 * (файл PEM). NULL — не создалось. */
void *qcssl_ctx_client(int insecure, const uint8_t *ca_pem, size_t ca_pem_n, const char *ca_file);
#ifdef QC_WITH_SERVER
/* Серверный контекст стенда: сертификат и ключ — DER. */
void *qcssl_ctx_server(const uint8_t *cert_der, size_t cert_n, const uint8_t *key_der, size_t key_n);
#endif
void  qcssl_ctx_free(void *ctx);

/* Соединение TLS. conn_ref — struct ngtcp2_crypto_conn_ref *: через него находится соединение ngtcp2. sni может быть
 * NULL только у контекста без проверки. Адрес вместо имени (sni=31.76.69.65 у узлов Xray с сертификатом на IP) в SNI не
 * уходит — RFC 6066 запрещает в нём адрес, так же поступают Go и Xray, — а сверяется с SAN IP. verify_name == 0
 * допустим лишь без проверки цепочки. NULL — не создалось. */
void *qcssl_new(void *ctx, void *conn_ref, const char *sni, const char *alpn, int server, int verify_name);
void  qcssl_free(void *ssl);
/* SHA-256 листового сертификата сервера (DER) — для pinSHA256 у hysteria2. 0 — есть, -1 — нет. */
int   qcssl_peer_sha256(void *ssl, uint8_t out[32]);
/* Листовой сертификат сервера (DER) в out[cap]: длина или -1 (нет или не уместился). */
int   qcssl_peer_der(void *ssl, uint8_t *out, size_t cap);
/* Клиентский сертификат (DER) и ключ (SEC1 ECPrivateKey, DER) — для серверов, которые узнают клиента
 * по ключу (MASQUE у WARP). 0 — поставлены. */
int   qcssl_ctx_client_cert(void *ctx, const uint8_t *cert, size_t cert_n, const uint8_t *key, size_t key_n);
/* Почему рукопожатие отказало, словами; NULL — отказал не TLS. */
const char *qcssl_why(void *ssl);

/* ---- сессии и 0-RTT (клиент) ---------------------------------------------------------------------
 *
 * Билет сессии, присланный сервером после рукопожатия, приходит обёртке через qc_session_new (quic.c) — она и
 * хранит билеты, здесь только TLS. Запись непрозрачна, годна в этом процессе и несёт секрет сессии. Со
 * следующим соединением к тому же серверу билет ставится в TLS до отправки ClientHello (qcssl_set_session):
 * рукопожатие идёт по PSK, а если билет разрешает early data, первые запросы уходят в пакетах 0-RTT, не
 * дожидаясь ответа сервера. */

/* Включить в контексте билеты сессий. Без вызова билеты не запрашиваются. */
void  qcssl_ctx_sessions(void *ctx);
/* Поставить в соединение сессию из записи. 1 — сессия установлена и разрешает 0-RTT, 0 — установлена, но 0-RTT
 * она не разрешает, -1 — запись не годится (срок, другое имя или ALPN). */
int   qcssl_set_session(void *ssl, const uint8_t *rec, size_t n);
/* Сервер принял 0-RTT? Спрашивать после рукопожатия. */
int   qcssl_early_accepted(void *ssl);

/* Реализует quic.c: пришёл новый билет соединения user (то, что лежит в ngtcp2_crypto_conn_ref.user_data). */
void  qc_session_new(void *user, const uint8_t *rec, size_t n);

#endif
