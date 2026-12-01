/* Test-only LD_PRELOAD for the dynamically linked net1 helper. In the manual,
 * single-node case only the watcher's one-shot probe drives s2p_qc_run; the
 * worker uses qc_on_readable/qc_on_timer in its own event loop. Arm the actual
 * probe socket before the harness resumes the server. No synthetic timeouts,
 * auth results or close calls: delegate every iteration to the real qc_run.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <inttypes.h>
#include <linux/filter.h>
#include <stdio.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct qc;
extern int s2p_qc_fd(const struct qc *);

int s2p_qc_run(struct qc *q, int timeout_ms) {
    static _Thread_local int (*run)(struct qc *, int);
    static _Thread_local ino_t armed, reentered;
    struct stat st;
    int fd = s2p_qc_fd(q);
    if (!run) {
        run = dlsym(RTLD_NEXT, "s2p_qc_run");
        if (!run) { fprintf(stderr, "cannot resolve s2p_qc_run: %s\n", dlerror()); _exit(1); }
    }
    if (fstat(fd, &st) == -1) { perror("fstat(probe)"); _exit(1); }
    if (armed != st.st_ino) {
        struct sock_filter drop[] = { BPF_STMT(BPF_RET | BPF_K, 0) };
        struct sock_fprog filter = { .len = 1, .filter = drop };
        struct timespec ts;
        if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof(filter)) == -1 ||
            clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
            perror("arm probe");
            _exit(1);
        }
        armed = st.st_ino;
        fprintf(stderr, "HY2_TEST_FILTERED inode=%ju mono=%jd.%09ld\n",
                (uintmax_t)armed, (intmax_t)ts.tv_sec, ts.tv_nsec);
    } else if (reentered != armed) {
        /* The caller actually took another turn while auth was impossible. */
        reentered = armed;
        fputs("HY2_TEST_REENTER\n", stderr);
    }
    return run(q, timeout_ms);
}
