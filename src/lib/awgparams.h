#ifndef STEER_AWGPARAMS_H
#define STEER_AWGPARAMS_H
#include "awg.h"
#define AW_UDP 65507
int aw_random(void *, size_t);
int aw_cps(const char *spec, uint8_t *buf, size_t *len);
int aw_validate(struct awg_conf *, const struct awg_secrets *, char *, size_t);
#endif
