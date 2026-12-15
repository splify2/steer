/* Только для стендов на socketpair. В песочнице запрещён send даже для AF_UNIX.
 * У write нет MSG_NOSIGNAL, поэтому процесс стенда отключает SIGPIPE. */
#include <signal.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((constructor)) static void ignore_pipe(void) { signal(SIGPIPE, SIG_IGN); }

ssize_t __wrap_send(int fd, const void *buf, size_t n, int flags) {
    /* Один отказ доставки xlossless из QUIC в локальную пару. */
    static _Thread_local int stalled;
    if (n==36 && (flags&MSG_DONTWAIT) && !stalled && getenv("XS_DG_STALL")) {
        stalled=1;
        errno=EAGAIN;
        return -1;
    }
    return write(fd, buf, n);
}
