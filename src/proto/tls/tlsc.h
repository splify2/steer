/* Клиент TLS 1.3 (RFC 8446) без ввода-вывода: рукопожатие для QUIC (RFC 9001) и для TLS поверх TCP.
 *
 * ЗАЧЕМ ВТОРОЙ, если есть tls13.c. Тот ведёт рукопожатие REALITY и security=tls одним проходом поверх сокета и с
 * Hello браузера; QUIC так не умеет: он возит сообщения рукопожатия в кадрах CRYPTO, а ключи забирает по
 * уровням (Initial, 0-RTT, Handshake, 1-RTT). Здесь поэтому машина состояний: на входе байты сообщений и уровень,
 * на выходе — сообщения, секреты уровней и билеты через struct tlsc_ops. Записей, сокетов и часов ожидания
 * нет: их держат src/proto/quic/qcssl.c (ngtcp2) и src/proto/tls/tlstcp.c (TCP).
 *
 * ЧТО УМЕЕТ. AES-128/256-GCM и ChaCha20-Poly1305; X25519, по HelloRetryRequest — P-256 и P-384; SNI, ALPN (без
 * согласованного протокола рукопожатие не проходит); билеты, PSK с (EC)DHE, 0-RTT у QUIC; сертификат клиента с
 * ключом ECDSA P-256; KeyUpdate у TCP. Чего нет намеренно: версий старше 1.3, сервера, PSK без обмена ключами,
 * аутентификации после рукопожатия, сжатых сертификатов, OCSP.
 *
 * СТРОГОСТЬ. Расширение, которого мы не предлагали, повтор расширения, лишний байт, сообщение не в свой черёд
 * или не на своём уровне, остаток сообщения на смене ключа — отказ с кодом тревоги по RFC 8446. */
#ifndef STEER_TLSC_H
#define STEER_TLSC_H
#include <stddef.h>
#include <stdint.h>
#include "cr_x509.h"

enum tlsc_level { TLSC_INITIAL = 0, TLSC_EARLY = 1, TLSC_HANDSHAKE = 2, TLSC_APP = 3 };

/* Ненулевой возврат secret и send — отказ рукопожатия. Порядок: сообщения уровня отдаются до секрета, который его
 * сменяет, поэтому слой записей вправе менять ключ передачи прямо в secret. */
struct tlsc_ops {
    int  (*secret)(void *user, enum tlsc_level level, int tx, const unsigned char *secret, size_t n);
    int  (*send)(void *user, enum tlsc_level level, const unsigned char *msg, size_t n);
    /* Новый билет: запись для tlsc_resume. Годна в этом процессе; внутри — секрет сессии. */
    void (*ticket)(void *user, const unsigned char *rec, size_t n);
};

/* Всё копируется, кроме roots: они обязаны пережить соединение. */
struct tlsc_conf {
    const struct cr_roots *roots;   /* NULL — цепочка и имя не проверяются (insecure, закреплённый отпечаток);
                                     * подпись CertificateVerify проверяется всегда */
    const char *host;               /* имя узла: SNI и имя в сертификате. Адрес в SNI не уходит, сверяется SAN IP */
    const char *alpn;               /* протоколы через запятую */
    const unsigned char *cert, *key;/* сертификат клиента (DER) и его ключ P-256 (32 байта); NULL — нет */
    size_t cert_n;
    unsigned char quic, tickets;    /* tickets — предлагать PSK и отдавать билеты */
};

struct tlsc;
struct tlsc *tlsc_new(const struct tlsc_conf *cf, const struct tlsc_ops *ops, void *user);
void tlsc_free(struct tlsc *t);

/* До tlsc_start. Параметры транспорта QUIC, уже закодированные. */
int  tlsc_set_transport(struct tlsc *t, const unsigned char *p, size_t n);
/* Продолжить сессию по записи билета. 1 — и 0-RTT предлагается, 0 — без 0-RTT, -1 — запись не годится (вышел
 * срок, другое имя или ALPN): рукопожатие пойдёт полное. */
int  tlsc_resume(struct tlsc *t, const unsigned char *rec, size_t n);

/* Отправить ClientHello. Ниже 0 — отказ (tlsc_alert). */
int  tlsc_start(struct tlsc *t);
/* Байты сообщений рукопожатия с уровня level, куски любые. 0 — принято; -1 — отказ: соединение мертво. */
int  tlsc_input(struct tlsc *t, enum tlsc_level level, const unsigned char *d, size_t n);
int  tlsc_started(const struct tlsc *t);
int  tlsc_done(const struct tlsc *t);
/* TCP: сменить свой ключ передачи (KeyUpdate без просьбы об ответном). */
int  tlsc_rekey(struct tlsc *t);

/* Код тревоги последнего отказа (RFC 8446, 6) и его причина словами; 0 и NULL — отказа не было. */
unsigned char tlsc_alert(const struct tlsc *t);
const char *tlsc_why(const struct tlsc *t);
/* Набор шифров: до ServerHello — набор билета (0-RTT), после — выбранный; 0 — ещё нет. */
unsigned tlsc_suite(const struct tlsc *t);
int  tlsc_early_accepted(const struct tlsc *t);
int  tlsc_resumed(const struct tlsc *t);
const unsigned char *tlsc_peer_transport(const struct tlsc *t, size_t *n);
/* Лист сервера (DER); NULL — его не было (сессия продолжена по билету). */
const unsigned char *tlsc_peer_cert(const struct tlsc *t, size_t *n);
/* SHA-256 листа: у продолженной сессии — из билета. 0 — есть. */
int  tlsc_peer_sha256(const struct tlsc *t, unsigned char out[32]);

/* HKDF-Expand-Label (RFC 8446, 7.1) с пустым контекстом: ключи записей и смена секрета. */
int  tlsc_expand(int md, const unsigned char *secret, size_t secret_n, const char *label, unsigned char *out, size_t out_n);
#define TLSC_AES128_GCM 0x1301
#define TLSC_AES256_GCM 0x1302
#define TLSC_CHACHA     0x1303
#endif
