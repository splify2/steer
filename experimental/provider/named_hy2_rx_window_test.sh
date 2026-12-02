#!/bin/sh
# Rootless: no sockets, namespaces, QUIC/crypto libraries or private HY2 state.
set -eu
cd "$(dirname "$0")"
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
printf x > "$dir/ca"
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections -I../../src/proto/quic -I../../src/proto/hysteria2
if [ "${SANITIZE:-0}" = 1 ]; then set -- "$@" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer; fi
${CC:-cc} "$@" -Dmalloc=fixture_malloc -c hy2_tcp_client.c -o "$dir/client.o"
${CC:-cc} "$@" named_hy2_rx_window_test.c "$dir/client.o" ../../src/proto/hysteria2/hy2wire.c -Wl,--gc-sections -o "$dir/check"
for c in paired bulk exact early-fin initial+1 grown+1 oom oom+1 grant-fail; do "$dir/check" "$c" "$dir/ca"; done
