#ifndef STEER_WBCONTROL_H
#define STEER_WBCONTROL_H
#include "plugkit.h"
int wb_control(const struct pk_args *a);
/* Supervisor-owned socketpair. The reverse direction carries one descriptor,
 * never paths, secrets or an arbitrary program. */
int wb_owner_request(int fd, int lease, int slot, unsigned char changed[256]);
int wb_owner_receive(int fd, int *lease);
#endif
