#!/bin/sh
# Host-only DOWN recovery test; no sockets or QUIC dependencies.
set -eu
cd "$(dirname "$0")/.."
. build/sources.sh
out=$(mktemp -d /tmp/hy2watchrecovery.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
set -- -O1 -g -Wall -Wextra -Werror -UNDEBUG -D_POSIX_C_SOURCE=200809L \
    -ffunction-sections -fdata-sections
if [ "${SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
fi
for dir in $(profile_var INC_DIRS); do set -- "$@" "-I$dir"; done
${CC:-cc} "$@" -DSTEER_HY2_INITIAL_READY_TEST \
    -Dclock_gettime=watch_clock -Dpthread_cond_timedwait=watch_wait \
    -c src/proto/hysteria2/hy2main.c -o "$out/main.o"
${CC:-cc} "$@" tests/hy2watchrecovery.c src/tunnel/pool.c "$out/main.o" src/proto/whyen.c $(profile_var LOG_SRC) \
    -Wl,--gc-sections,--wrap=pool_race_first,--wrap=malloc,--wrap=calloc,--wrap=pthread_create \
    -pthread -o "$out/test"
"$out/test"
