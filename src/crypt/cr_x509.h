/* Сертификаты X.509: разбор, хранилище корней и путь до него (RFC 5280, RFC 6125). Правила — в cr_x509.c. */
#ifndef STEER_CR_X509_H
#define STEER_CR_X509_H
#include "cr.h"

struct cr_span { const unsigned char *p; size_t n; };

enum cr_key_type { CR_KEY_NONE = 0, CR_KEY_RSA = 1, CR_KEY_EC = 2, CR_KEY_ED25519 = 3 };
struct cr_key {
    uint8_t type, curve;                        /* curve — enum cr_curve у CR_KEY_EC */
    struct cr_span a, e;                        /* RSA: модуль и показатель; EC: точка 04||X||Y; Ed25519: 32 байта */
};
enum cr_sig_type { CR_SIG_NONE = 0, CR_SIG_PKCS1 = 1, CR_SIG_PSS = 2, CR_SIG_ECDSA = 3, CR_SIG_ED25519 = 4 };

/* Разобранный сертификат: указатели внутрь DER вызывающего, своей памяти нет. */
struct cr_cert {
    struct cr_span tbs, issuer, subject, sig, san, nc;
    struct cr_span cn;                          /* имя из CN, по которому приняли лист без SAN: ставит проверка цепочки */
    struct cr_key key;
    int64_t from, to;                           /* секунды с 1970 года */
    int32_t pathlen;                            /* -1 — не ограничен */
    uint8_t sig_type, sig_hash;                 /* enum cr_sig_type и enum cr_alg; NONE — алгоритм не поддержан */
    uint8_t ca, bad_critical;                   /* есть критическое расширение, которое мы не обрабатываем */
    uint8_t has_ku, has_eku, eku_server;        /* eku_server: serverAuth или anyExtendedKeyUsage */
    uint16_t ku;                                /* биты keyUsage: 0 — digitalSignature, 5 — keyCertSign */
};
int cr_x509_parse(struct cr_cert *c, const unsigned char *der, size_t n);
/* Только ключ: сертификат, которому доверяют не по цепочке, расширениями может не радовать. */
int cr_x509_key(struct cr_key *k, const unsigned char *der, size_t n);
int cr_key_verify(const struct cr_key *k, int sig_type, int hash, const unsigned char *digest,
                  const unsigned char *sig, size_t sig_n);

struct cr_roots;
/* Корни из текста PEM. Запись, которая в корни не годится (не CA, ключ не поддержан), пропускается. Истёкшая остаётся:
 * у роутера без батарейки часы на старте врут, и отброшенный при загрузке корень не вернулся бы до перезапуска, а
 * срок всё равно сверяет каждая проверка цепочки. NULL — ни одного корня. */
struct cr_roots *cr_roots_pem(const unsigned char *pem, size_t n);
struct cr_roots *cr_roots_der(const unsigned char *der, size_t n);
/* Слить b в конец a; b освобождается. NULL с одной стороны — другая как есть. Не хватило памяти — освобождаются обе
 * и возвращается NULL: набор без части корней хуже, чем отказ. Нужно тому, кто читает файл корней частями. */
struct cr_roots *cr_roots_join(struct cr_roots *a, struct cr_roots *b);
void   cr_roots_free(struct cr_roots *r);
size_t cr_roots_mem(const struct cr_roots *r, size_t *count);

enum { CR_X509_OK = 0, CR_X509_EPARSE = -1, CR_X509_ECHAIN = -2, CR_X509_ENOMEM = -3 };
/* der[0] — лист, остальные — промежуточные в любом порядке, лишние не мешают. host — имя или адрес. */
int cr_x509_verify(const struct cr_roots *r, const unsigned char *const *der, const size_t *der_n, size_t count,
                   const char *host, int64_t now);
#endif
