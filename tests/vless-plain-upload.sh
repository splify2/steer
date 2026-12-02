#!/bin/sh
# Test the production dialer and net1 of a host build/build-libs.sh package.
set -eu
pkg=$(realpath "${1:?usage: sh tests/vless-plain-upload.sh HOST_BUILD}")
cd "$(dirname "$0")/.."
. build/sources.sh
out=$(mktemp -d /tmp/vless-plain-upload-test.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
for d in $(profile_var INC_DIRS); do printf '%s\n' "-I$d"; done > "$out/includes"
o=$pkg/obj/plug-vless
cc -O2 -Wall -Wextra -Werror @"$out/includes" -include "$pkg/obj/s2p-names.h" \
   tests/vless-plain-upload.c "$o/src_proto_vless_vldial.c.o" "$o/src_proto_vless_client.c.o" \
   "$o/src_proto_vless_vless_proto.c.o" "$o/src_proto_vless_vision.c.o" \
   -Wl,--gc-sections "$pkg/plugins/net1/lib/libs2p-net.so.1" -Wl,-rpath-link,"$pkg" -o "$out/test"
unshare -n sh -ec 'ip link set lo up; ulimit -c 0; LD_LIBRARY_PATH="$2/plugins/net1/lib:$2" exec "$1"' sh "$out/test" "$pkg"
