/* No registration, TLS or netlink code linked into the offline adapter. */
#include "wbcontrol.h"
#include "wbexpand.h"
#include "wbtask.h"
#include "ownerlease.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "scan-owner")) {
        int lease = -1, peer = wb_owner_receive(atoi(argv[2]), &lease), slot;
        struct wb_work work;
        if (peer < 0 || wb_take(peer, &work, &slot) != 1 || work.t.act != WB_SCAN || owner_enter(lease))
            return 1;
        owner_lock(lease, 1, F_UNLCK);
        return write(peer, "A", 1) == 1 ? 0 : 1;
    }
    if (argc == 3 && !strcmp(argv[1], "owner")) {
        int lease = -1, peer = wb_owner_receive(atoi(argv[2]), &lease), slot;
        if (peer < 0 || recv(peer, &slot, sizeof slot, 0) != sizeof slot) return 1;
        if (getenv("TEST_INTERRUPT") || owner_enter(lease)) return 1;
        unsigned char changed[256] = {0};
        changed[2] = 1;
        owner_lock(lease, 1, F_UNLCK);
        return send(peer, changed, sizeof changed, MSG_NOSIGNAL) == sizeof changed ? 0 : 1;
    }
    if (argc == 5 && !strcmp(argv[1], "warp-scan") && !strcmp(argv[3], "--conf")) {
        FILE *f = fopen(argv[4], "rb");
        if (!f) return 1;
        int c;
        while ((c = fgetc(f)) != EOF)
            putchar(c);
        return fclose(f) != 0;
    }
    if (argc == 2 && !strcmp(argv[1], "warp-expand")) return cmd_warp_expand();
    if (argc < 2) return 2;
    struct pk_args a = {.cmd = argv[1], .pos = (const char **)(argv + 2), .npos = argc - 2};
    return wb_control(&a);
}
