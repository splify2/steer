#ifndef STEER_QCCRYPTO_H
#define STEER_QCCRYPTO_H
#include <ngtcp2/ngtcp2_crypto.h>
/* Шифры и пределы набора TLS 1.3 (0x1301..0x1303). NULL — набора нет. */
ngtcp2_crypto_ctx *qccrypto_suite(ngtcp2_crypto_ctx *ctx, unsigned suite);
#endif
