#!/bin/sh
# Standalone Linux host test: fake fork/kill, real event pipes and supervisor.
set -eu
cd "$(dirname "$0")/.."
. build/sources.sh
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
set -- -O1 -g -Wall -Wextra -UNDEBUG -ffunction-sections -fdata-sections
if [ "${SANITIZE:-0}" = 1 ]; then
    set -- "$@" -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
fi
for d in $(profile_var INC_DIRS); do set -- "$@" "-I$d"; done
${CC:-cc} "$@" $(profile_var THIRD_DEFS) -DSTEER_HY2_RESELECT_FIXTURE \
    -c src/daemon/supd.c -o "$out/supd.o"
${CC:-cc} "$@" $(profile_var THIRD_DEFS) -DSTEER_HY2_RESELECT_FIXTURE \
    -c tests/supd-hy2-reselect.c -o "$out/fixture.o"
for f in $(profile_var CORE_SRC); do
    case "$f" in src/daemon/main.c|src/daemon/supd.c) ;; *) set -- "$@" "$f";; esac
done
${CC:-cc} "$@" $(profile_var THIRD_DEFS) "$out/supd.o" "$out/fixture.o" \
    -Wl,--gc-sections,--wrap=fork,--wrap=kill,--wrap=pipe2,--wrap=waitpid,--wrap=loop_child,--wrap=loop_fd_add \
    -Wl,--wrap=realloc,--wrap=strdup \
    -pthread -ldl -o "$out/test"
"$out/test"
