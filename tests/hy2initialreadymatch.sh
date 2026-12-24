#!/bin/sh
# Standalone host regression; no network, crypto dependencies or in-tree outputs.
set -eu
cd "$(dirname "$0")/.."
. build/sources.sh
out=$(mktemp -d /tmp/hy2initialreadymatch.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
set --
for dir in $(profile_var INC_DIRS); do set -- "$@" "-I$dir"; done
${CC:-cc} -O2 -Wall -Wextra -Werror -UNDEBUG -D_POSIX_C_SOURCE=200809L \
    -DSTEER_HY2_INITIAL_READY_TEST "$@" -ffunction-sections -fdata-sections \
    tests/hy2initialreadymatch.c src/proto/hysteria2/hy2main.c src/lib/evline.c src/lib/jsonw.c src/proto/whyen.c $(profile_var LOG_SRC) \
    -Wl,--gc-sections,--wrap=fclose,--wrap=pthread_create,--wrap=pthread_detach,--wrap=pthread_cond_timedwait,--wrap=clock_gettime \
    -pthread -o "$out/hy2initialreadymatch"
"$out/hy2initialreadymatch"
