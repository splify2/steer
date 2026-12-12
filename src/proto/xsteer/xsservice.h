#ifndef STEER_XSSERVICE_H
#define STEER_XSSERVICE_H
#include "xschannel.h"
int xs_save_settings(struct xs_conf *c, struct xs_secrets *sec, const char *path);
int xs_enroll_new(struct xs_conf *c, struct xs_secrets *sec, const char *path);
int xs_dns_zone(struct xs_session *s,int port,const struct xs_conf *c);
int xs_dns_serve(struct xs_session *s, int port);
int xs_dns_query(struct xs_session *s, const uint8_t *q, size_t n, uint8_t **r, size_t *rn);
int xs_service_serve(struct xs_session *s, const struct xs_conf *c);
int xs_service_client(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec,
                      const char *digest, const char *output);
#endif
