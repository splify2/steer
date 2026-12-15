/* Общие для дампа и стенда форматы rtnetlink; не часть ABI libsteer. */
#ifndef STEER_RTNL_INTERNAL_H
#define STEER_RTNL_INTERNAL_H
#include "rtnl.h"
#include <linux/rtnetlink.h>

struct rtnl_path_choice {
    struct rtnl_path *path;
    int af, prefix;
    uint32_t metric;
};
void rtnl_path_consider(const struct nlmsghdr *h, void *ctx);
void rtnl_path_reset(void *ctx);
size_t rtnl_default_msg(uint8_t buf[128], int fam, int table, int type, int ifindex, int metric,
                        const void *via);
#endif
