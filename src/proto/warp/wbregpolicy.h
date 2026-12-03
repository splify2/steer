#ifndef STEER_WBREGPOLICY_H
#define STEER_WBREGPOLICY_H
struct wb_reg_policy {
    int interval, daily, external;
};
int wb_read_policy(const char *etc, struct wb_reg_policy *p);
#endif
