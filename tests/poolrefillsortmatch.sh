#!/bin/sh
# Offline recovery: flow selection during sorting and revalidation of the winner.
set -eu
cd "$(dirname "$0")/.."
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
if [ "${SANITIZE:-0}" = 1 ]; then set -- "$@" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer; fi
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" tests/poolrefillsortmatch.c src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    src/proto/vless/vldial.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
    -Wl,--gc-sections,--wrap=qsort -pthread -ldl -o "$dir/check"
for mode in 0 1 2 3 4 5 6; do "$dir/check" "$mode"; done
