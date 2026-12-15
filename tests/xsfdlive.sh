#!/bin/sh
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
obj=$host/obj/plug-xsteer
export STEER_XNODE_PACKET="$host/xsfdlive"
export STEER_XNODE_TEST="$host/plugins/xsteer/bin/xsteer"
cc -Wall -Wextra -Werror -Wl,--gc-sections $(make -s print-inc) tests/xsfdlive.c "$obj"/src_proto_*.o \
    "$obj"/src_plugkit_plugkit.c.o "$obj"/src_plugkit_pkjson.c.o "$obj"/src_lib_ctlcall.c.o \
    "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -o "$STEER_XNODE_PACKET"
root=$(realpath "${XSTEER_GO:-../xsteer-go}")
overlay=$host/xsfd-overlay.json
python3 -c 'import json,sys; print(json.dumps({"Replace":{sys.argv[1]:sys.argv[2]}}))' \
    "$root/node/steer_fd_test.go" "$PWD/tests/xsfdnode.go.in" >"$overlay"
cd "$root"
if [ "${1:-}" = build ]; then
    go test -overlay "$overlay" -run '^$' ./node
    exit
fi
go test -overlay "$overlay" -race -v -count=1 -run '^(TestSteerFD|TestNode|TestRenewalAndRotation)$' ./node
