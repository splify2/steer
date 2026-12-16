/* No registration, TLS or netlink code linked into the offline adapter. */
#include "wbcontrol.h"
#include "wbclient.h"
#include "ctlcall.h"
#include "wbexpand.h"
#include "wbtask.h"
#include "ownerlease.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
/* Для вывода warp-scan подменяем только разговор с демоном. */
int ctlcall_same_daemon(const char *spec, const char *state, int timeout) {
    (void)spec; (void)state; (void)timeout;
    return 1;
}
const char *pk_key_str(const struct pk_out *po, const char *key) { return pkj_str(pkj_get(po->keys, key)); }
int wb_random_id(char id[33]) {
    strcpy(id, "01010101010101010101010101010101");
    return 0;
}
char *ctlcall_roundtrip(const char *line, const char *body, size_t n, int timeout) {
    (void)body; (void)n; (void)timeout;
    if (!strncmp(line, "warp-status ", 12)) return strdup("{\"config_rev\":\"abababababababababababababababab\"}");
    if (!strncmp(line, "warp-action ", 12)) return strdup("{\"ok\":true}");
    return strdup(getenv("TEST_JOB"));
}
int ctlcall_parse(const char *s, struct ctlcall_resp *r) {
    *r = (struct ctlcall_resp){.out = {strdup(s), strlen(s)}};
    return 0;
}
void ctlcall_resp_free(struct ctlcall_resp *r) { free(r->out.p); }
int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "scan-cli"))
        return wb_cli_scan(&(struct pk_out){.tun.name = "cf"});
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
