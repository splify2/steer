#!/bin/sh
# Offline; optional path to reference sources for A/B, optional SANITIZE=address or thread.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "${1:-$here/..}"
. ./build/sources.sh
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
cp "$here/poolracelaunch.c" "$d/test.c"
set -- -O1 -g -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
case ${SANITIZE:-} in address) set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer;;
thread) set -- "$@" -fsanitize=thread;; '') ;; *) exit 2;; esac
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" -Itests "$d/test.c" src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    src/proto/vless/vldial.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
    -Wl,--gc-sections,--wrap=pthread_create,--wrap=malloc -pthread -ldl -o "$d/check"
rc=0
for mode in 0 1 2 3 4 5 6 7 8 9 10 11; do timeout 10 "$d/check" "$mode" || rc=1; done
exit "$rc"
