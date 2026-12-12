/* Обрыв записи после version, до первого байта subscribe. */
#include <stdlib.h>
#include <sys/socket.h>

int __real_connect(int, const struct sockaddr *, socklen_t);
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    static int connected;
    int rc = __real_connect(fd, addr, len);
    if (!rc && ++connected == 2 && getenv("STEER_TEST_SHUT_WR"))
        shutdown(fd, SHUT_WR);
    return rc;
}
