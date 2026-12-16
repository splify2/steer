#ifndef STEER_TLSWAIT_H
#define STEER_TLSWAIT_H

#include <errno.h>
#include <poll.h>
#include "tls13.h"
#include "monotime.h"

/* У синхронных клиентов тоже неблокирующее чтение записей. Служебные
 * записи и сигналы не продлевают срок, целая запись не требует poll. */
static inline int tls_wait_data(struct tls13 *t, int fd, int64_t end,
                                const unsigned char **p, size_t *n) {
    for (;;) {
        if (steer_mono_ms() >= end) return TLS13_ETIMEOUT;
        int rc = tls13_read_ref(t, p, n);
        if (rc || *n) return rc;
        if (tls13_has_record(t)) continue;
        int64_t left = end - steer_mono_ms();
        if (left <= 0) return TLS13_ETIMEOUT;
        struct pollfd pf = { fd, POLLIN, 0 };
        int pr = poll(&pf, 1, (int)left);
        if (pr < 0 && errno != EINTR) return TLS13_EIO;
        if (!pr) return TLS13_ETIMEOUT;
    }
}
#endif
