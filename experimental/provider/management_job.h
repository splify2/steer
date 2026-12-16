/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef STEER_MANAGEMENT_JOB_H
#define STEER_MANAGEMENT_JOB_H
#include <stddef.h>
#include <stdio.h>
int steer_management_network(FILE *);
#include <stdint.h>
#define STEER_JOB_REPORT 2
struct steer_prototype_config;
struct steer_policy;
/* Copied by the worker, evaluated only on the owner after revision check. */
struct steer_job_route {
    char inbound[65], target[255];
    uint16_t port;
    enum { JOB_READ, JOB_CONNECTIONS, JOB_DNS_LOG, JOB_DNS_RESULT } operation;
    unsigned rcode, ttl, ipv6;
};
int steer_management_explain(const struct steer_prototype_config *,const struct steer_policy *,
    const struct steer_job_route *,uint64_t,char *,size_t);
/* One read-only job on the bounded configuration worker. */
int steer_management_job(const char *,size_t,uint64_t,char *,size_t,struct steer_job_route *);
#endif
