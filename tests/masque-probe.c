/* Offline link test against the same objects as the production package. */
#include "pxmasque.h"
#include <stdio.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    struct px_mq_cfg c = {.ep = "127.0.0.1", .v4 = "172.16.0.2", .port = atoi(argv[1])};
    if (fread(c.spki, 1, sizeof c.spki, stdin) != sizeof c.spki ||
        fread(c.priv, 1, sizeof c.priv, stdin) != sizeof c.priv)
        return 2;
    int rtt;
    char why[256] = {0};
    int rc = px_mq_probe(&c, 5000, &rtt, why, sizeof why);
    if (rc) fprintf(stderr, "local MASQUE: %s\n", why);
    return rc != 0;
}
