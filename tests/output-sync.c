/* Сбой fsync на обычном файле или на каталоге после публикации. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

int fsync(int fd) {
    static int interrupted;
    struct stat st;
    const char *mode = getenv("STEER_TEST_SYNC");
    if (mode && fstat(fd, &st) == 0) {
        if (S_ISDIR(st.st_mode) && !strcmp(mode, "dir")) { errno = EIO; return -1; }
        if (S_ISREG(st.st_mode) && !strcmp(mode, "signal") && !interrupted++) {
            errno = EINTR;
            return -1;
        }
    }
    return (int)syscall(SYS_fsync, fd);
}
