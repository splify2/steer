#ifndef STEER_XSSERVICE_H
#define STEER_XSSERVICE_H
#include "xschannel.h"
int xs_save_settings(struct xs_conf *c, struct xs_secrets *sec, const char *path);
int xs_enroll_new(struct xs_conf *c, struct xs_secrets *sec, const char *path);
int xs_dns_serve(struct xs_session *s, const struct xs_conf *c);
int xs_dns_query(struct xs_session *s, const uint8_t *q, size_t n, uint8_t **r, size_t *rn);
int xs_service_serve(struct xs_session *s, const struct xs_conf *c);
int xs_service_client(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec,
                      const char *digest, const char *output);
int xs_fetch_update(int fd,struct xs_conf *c,const struct xs_secrets *sec,uint64_t *revision);
int xs_apply_update(struct xs_conf *c,const struct xs_secrets *sec,const uint8_t hub_ca[32],
                    const uint8_t *p,size_t n,uint64_t *revision);
#endif
