/* SPDX-License-Identifier: GPL-3.0-only */
/* Test harness. stdin is a connected, blocking loopback socket. */
#include "vless_proto.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const unsigned char ip[] = {127, 0, 0, 1};
    unsigned char uuid[16], wire[512], response[64];
    size_t n, sent = 0, received = 0, skip = 0;
    assert(argc == 3 && !vless_uuid_parse(argv[1], uuid));
    int port = atoi(argv[2]);
    assert(port > 0 && port <= 65535);
    n = vless_build_request(uuid, VLESS_CMD_TCP, NULL, ip, (uint16_t)port, NULL, wire, sizeof wire);
    assert(n && n + 6 <= sizeof wire);
    memcpy(wire + n, "sample", 6);
    while (sent < n + 6) {
        ssize_t count = send(STDIN_FILENO, wire + sent, n + 6 - sent, MSG_NOSIGNAL);
        assert(count > 0);
        sent += (size_t)count;
    }
    assert(!shutdown(STDIN_FILENO, SHUT_WR));
    for (;;) {
        assert(received < sizeof response);
        ssize_t count = read(STDIN_FILENO, response + received, sizeof response - received);
        assert(count >= 0);
        if (!count) break;
        received += (size_t)count;
    }
    assert(!vless_parse_response(response, received, &skip));
    assert(received == skip + 16 && !memcmp(response + skip, "after-fin:elpmas", 16));
    return 0;
}
