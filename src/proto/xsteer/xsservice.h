#ifndef STEER_XSSERVICE_H
#define STEER_XSSERVICE_H
#include "xschannel.h"
int xs_service_serve(struct xs_session *s, const char *dir);
int xs_service_client(struct xs_session *s, struct xs_conf *c, struct xs_secrets *sec,
                      const char *digest, const char *output);
#endif
