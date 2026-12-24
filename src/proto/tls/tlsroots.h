#ifndef STEER_TLSROOTS_H
#define STEER_TLSROOTS_H
#include "cr_x509.h"
/* Корни из файла PEM (NULL или "" — CERTV_DEFAULT_ROOTS) для TLS поверх tlsc. NULL — файла нет, он не читается или
 * корней в нём нет. Кэша нет, в отличие от certverify.c: контекст QUIC живёт долго сам, а новый файл должен
 * подействовать без перезапуска. */
struct cr_roots *tls_roots_file(const char *path);
#endif
