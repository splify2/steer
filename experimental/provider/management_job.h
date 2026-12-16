/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_MANAGEMENT_JOB_H
#define STEER_MANAGEMENT_JOB_H
#include <stddef.h>
#include <stdint.h>
#define STEER_JOB_REPORT 2
/* One read-only job on the bounded configuration worker. */
int steer_management_job(const char *,size_t,uint64_t,char *,size_t);
#endif
