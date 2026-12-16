#ifndef STEER_TLSSTREAM_H
#define STEER_TLSSTREAM_H
/* TLS 1.3 net1. Принимает владение fd и возвращает поток, либо -1. */
int qcssl_tcp(int fd, const char *name, const char *alpn, const char *pem, const char *file);
#endif
