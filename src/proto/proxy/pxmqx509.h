/* Сертификат клиента MASQUE и ключ сервера (подробности — в pxmqx509.c). */
#ifndef STEER_PXMQX509_H
#define STEER_PXMQX509_H

#include <stddef.h>

#define PX_SPKI_P256 91         /* SubjectPublicKeyInfo P-256, DER */
#define PX_SEC1_P256 121        /* ECPrivateKey (SEC1) P-256 с открытой половиной, DER */

size_t px_p256_spki(const unsigned char pub[65], unsigned char out[PX_SPKI_P256]);
size_t px_p256_sec1(const unsigned char priv[32], const unsigned char pub[65], unsigned char out[PX_SEC1_P256]);
/* Самоподписанный сертификат ключа priv (сутки, пустые имена). 0 — готов, длина в *outn. */
int px_mq_cert(const unsigned char priv[32], unsigned char *out, size_t cap, size_t *outn);
/* SubjectPublicKeyInfo сертификата (DER): указатель внутрь cert и длина. 0 — найден. */
int px_cert_spki(const unsigned char *cert, size_t n, const unsigned char **spki, size_t *spki_n);

#endif
