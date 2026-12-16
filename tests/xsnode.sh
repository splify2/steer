#!/bin/sh
# После make libs-test. Стенд с локальным Pebble и настоящей программой плагина.
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
go_src=${XSTEER_GO:-../xsteer-go}
export STEER_XNODE_TEST="$host/plugins/xsteer/bin/xsteer"
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
obj="$host/obj/plug-xsteer/src_proto_xsteer"
export STEER_XNODE_PACKET="$host/xsnodepacket"
# Используем объекты установленного плагина с тем же API net1.
cc -Wall -Wextra -Werror -Wl,--gc-sections $(make -s print-inc) tests/xsnodepacket.c \
    "${obj}_xsservice.c.o" "${obj}_xslink.c.o" "${obj}_xspath.c.o" "${obj}_xsquic.c.o" "${obj}_xschannel.c.o" "${obj}_xscert.c.o" "${obj}_xsprovider.c.o" \
    "${obj}_xsconf.c.o" "${obj}_xsstream.c.o" "${obj}_xsepoch.c.o" \
    "${obj}_xswire.c.o" "${obj}_xshake.c.o" "${obj}_xsconn.c.o" \
    "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -o "$STEER_XNODE_PACKET"
for file in v2.txt v274825916.txt; do cmp "tests/xsinvite/$file" "$go_src/invite/testdata/$file"; done
cc -Wall -Wextra -Werror -Isrc/proto/xsteer tests/xsinvitematch.c \
    "${obj}_xsinvite.c.o" "${obj}_xslink.c.o" "${obj}_xsconf.c.o" \
    "$host/plugins/net1/lib/libs2p-net.so.1" -ldl -o "$host/xsinvitematch"
"$host/xsinvitematch" tests/xsinvite/v2.txt tests/xsinvite/v274825916.txt
[ "${1:-}" != build ] || exit 0
(cd "$go_src" && go test -count=1 -race ./node)
