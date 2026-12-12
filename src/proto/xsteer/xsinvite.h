#ifndef STEER_XSINVITE_H
#define STEER_XSINVITE_H
#include "xsconf.h"
#define XS_INVITE_MAX 87475
#define XS_PROFILE_PAD 65536
int xs_invite_open(const char *link, const char *pin, unsigned char *body, size_t *size);
int xs_invite_export(const struct xs_conf *c, const struct xs_secrets *sec, char *out);
int xs_bootstrap(const char *link, const char *path);
#endif
