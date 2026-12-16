/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_REALITY_H
#define STEER_LAB_REALITY_H
#include <stdint.h>
struct lab_reality_config;
struct lab_reality;
struct lab_reality_config *lab_reality_configure(const char *, const char *, const char *);
void lab_reality_clear(struct lab_reality_config *);
struct lab_reality *lab_reality_open(struct lab_reality_config *, int);
void lab_reality_close(struct lab_reality *);
int lab_reality_shutdown(struct lab_reality *);
int lab_reality_io(struct lab_reality *, int, uint8_t *, uint32_t, uint32_t *);
#endif
