#!/bin/sh
# Offline; same existing tunnel fixture as poolpickbench, no setup of a test TUN/socket.
set -eu
cd "$(dirname "$0")/.."
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
if [ "${SANITIZE:-0}" = 1 ]; then
    set -- "$@" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer
fi
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" tests/poolschedmatch.c src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    src/proto/vless/vldial.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
    -Wl,--gc-sections -pthread -ldl -o "$dir/check"
for args in '16 0 0' '1023 1 0' '1024 0 0' '1024 1 1' '1025 1 0' '65536 1 0'; do
    "$dir/check" $args
done
