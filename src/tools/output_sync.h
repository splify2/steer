#ifndef STEER_OUTPUT_SYNC_H
#define STEER_OUTPUT_SYNC_H
#include <errno.h>
#include <unistd.h>

/* Сигнал не означает отказ носителя. Саму запись заново не делаем. */
static inline int output_sync(int fd) {
    int rc;
    do {
        rc = fsync(fd);
    } while (rc < 0 && errno == EINTR);
    return rc;
}
#endif
