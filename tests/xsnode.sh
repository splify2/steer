#!/bin/sh
# После make libs-test. Стенд с локальным Pebble и настоящей программой плагина.
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
go_src=${XSTEER_GO:-../xsteer-go-node}
export STEER_XNODE_TEST="$host/plugins/xsteer/bin/xsteer"
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
obj="$host/obj/plug-xsteer/src_proto_xsteer"
for file in v2.txt v274825916.txt; do cmp "tests/xsinvite/$file" "$go_src/invite/testdata/$file"; done
cc -Wall -Wextra -Werror -Isrc/proto/xsteer tests/xsinvitematch.c \
    "${obj}_xsinvite.c.o" "${obj}_xslink.c.o" "${obj}_xsconf.c.o" \
    "$host/plugins/net1/lib/libs2p-net.so.1" -ldl -o "$host/xsinvitematch"
"$host/xsinvitematch" tests/xsinvite/v2.txt tests/xsinvite/v274825916.txt
(cd "$go_src" && go test -count=1 -race ./node)
