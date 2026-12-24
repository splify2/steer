#!/bin/sh
# Offline comparison of the recovery preparation lock, not network failover time.
set -eu
driver=$(realpath "$(dirname "$0")/poolrefillsortbench.c")
cd "${1:-"$(dirname "$0")/.."}"
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
cp "$driver" "$dir/driver.c"
${CC:-cc} "$@" -Itests "$dir/driver.c" src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    -Wl,--gc-sections,--wrap=qsort,--wrap=pthread_mutex_lock,--wrap=pthread_mutex_unlock src/proto/vless/vldial.c src/proto/vless/vless_proto.c src/proto/vless/vision.c -pthread -ldl -o "$dir/bench"
printf 'candidates,free,sorted,rounds,cpu_us_first_lock\n'
for args in '16 8' '1024 512' '8192 64' '8192 4096' '65536 32'; do
    "$dir/bench" $args 2>"$dir/stderr" || { cat "$dir/stderr" >&2; exit 1; }
done
