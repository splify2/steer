#!/bin/sh
# Offline selection semantics, not a network or transport benchmark.
set -eu
cd "$(dirname "$0")/.."
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
if [ "${SANITIZE:-0}" = 1 ]; then set -- "$@" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer; fi
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" tests/poollatrankmatch.c src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    src/proto/vless/vldial.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
    -Wl,--gc-sections -pthread -ldl -o "$dir/check"
for args in '16 0 0' '127 0 0' '128 0 0' '129 0 1' '197 0 0' '128 1 0' '65536 0 0'; do
    "$dir/check" $args
done
