/* One anonymous inode per short mutation. Process locks (not flock/OFD locks):
 * descriptor passing must NOT transfer the daemon's authorization lock. Death
 * of either process releases its byte. Never hold byte 1 during network I/O. */
#ifndef STEER_OWNERLEASE_H
#define STEER_OWNERLEASE_H
#include <fcntl.h>
static inline int owner_lock(int fd, int byte, short type) {
    struct flock l = {.l_type = type, .l_whence = SEEK_SET, .l_start = byte, .l_len = 1};
    return fcntl(fd, F_SETLK, &l);
}
static inline int owner_enter(int fd) {
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 1};
    if (owner_lock(fd, 1, F_WRLCK) < 0) return -1;
    if (fcntl(fd, F_GETLK, &l) == 0 && l.l_type == F_WRLCK) return 0;
    owner_lock(fd, 1, F_UNLCK);
    return -1;
}
#endif
