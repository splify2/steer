/* Private local seqpacket protocol, not a ctl command. One anonymous reply
 * socket and one requester-locked anonymous inode per short operation. */
#ifndef STEER_OWNERGATE_H
#define STEER_OWNERGATE_H
#include "ownerlease.h"
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#define OG_MAGIC 0x57424731u
enum og_op { OG_CHECK, OG_HOLD, OG_REFRESH, OG_REFRESH_NEXT, OG_COMMIT, OG_RELEASE, OG_INFO };
enum og_result { OG_OK, OG_BUSY, OG_STALE, OG_IO, OG_DENIED, OG_LOST };
struct og_request {
    uint32_t magic, op;
    uint64_t generation;
    char rev[33], job[33], member[32];
};
struct og_ack {
    uint32_t magic, result;
    uint64_t generation;
    char job[33], rev[33];
    int in_use;
};
static inline int og_hex(const char s[33]) {
    return !s[32] && strnlen(s, 33) == 32 && strspn(s, "0123456789abcdef") == 32;
}
static inline int og_valid(const struct og_request *q) {
    return q->magic == OG_MAGIC && q->op <= OG_INFO && og_hex(q->rev) && og_hex(q->job) && q->member[0] &&
           memchr(q->member, 0, sizeof q->member);
}
static inline int og_held(int fd, pid_t owner) {
    struct stat s;
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 1, .l_len = 1};
    return !fstat(fd, &s) && S_ISREG(s.st_mode) && !s.st_nlink && !fcntl(fd, F_GETLK, &l) && l.l_type == F_WRLCK &&
           l.l_pid == owner;
}
/* A caller closes the returned lease after its local operation, BEFORE any
 * network verify. */
int wb_gate_info(int, const struct og_request *, int *, struct og_ack *);
int wb_gate(int fd, const struct og_request *q, int *lease);
#endif
