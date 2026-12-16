#ifndef STEER_XSINVITE_H
#define STEER_XSINVITE_H
#include "xsconf.h"
#define XS_PROFILE_PAD 131072
#define XS_INVITE_MAX (8 + ((XS_PROFILE_PAD + 64) * 4 + 2) / 3)
int xs_invite_open(const char *link, const char *pin, unsigned char *body, size_t *size);
int xs_invite_export(const struct xs_conf *c, const struct xs_secrets *sec, char *out);
int xs_bootstrap(const char *link, const char *path);
#endif
