#!/bin/sh
# Длинный локальный стенд после ext-test.sh. Нужен также репозиторий Go.
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export STEER_XNODE_PLATEAU="$host/xsplateau"
cc -Wall -Wextra -Werror -Wl,--gc-sections -Wl,--wrap=s2p_tun_open -Wl,--wrap=s2p_steer_state_dir -Wl,--wrap=s2p_run_quiet -Isrc/tunnel tests/xsplateau.c \
    "$host"/obj/plug-xsteer/*.o "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -o "$STEER_XNODE_PLATEAU"
[ "${1:-}" != build ] || exit 0
cd "${XSTEER_GO:-../xsteer-go}"
XSTEER_TEST_PLATEAU=1 go test -race -v -count=1 -run '^TestParallelSessions$' ./node
