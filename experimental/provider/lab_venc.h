/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_LAB_VENC_H
#define STEER_LAB_VENC_H
#include <stdint.h>
struct lab_venc_config;
struct lab_venc;
struct steer_lab_tls;
typedef int (*lab_transport_io)(struct steer_lab_tls *, int, uint8_t *, uint32_t, uint32_t *);
struct lab_venc_config *lab_venc_configure(const char *keys, const char *mode, int tickets);
void lab_venc_clear(struct lab_venc_config *);
struct lab_venc *lab_venc_open(struct lab_venc_config *, struct steer_lab_tls *, lab_transport_io);
void lab_venc_close(struct lab_venc *);
int lab_venc_switch_read(struct lab_venc *);
int lab_venc_io(struct lab_venc *, int, uint8_t *, uint32_t, uint32_t *);
#endif
