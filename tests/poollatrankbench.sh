#!/bin/sh
# Same input and actual assignments on both versions. One measured round may
# contain up to N replacements. No network, fd timing or payload in this gate.
set -eu
driver=$(realpath "$(dirname "$0")/poollatrankbench.c")
cd "${1:-"$(dirname "$0")/.."}"
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
cp "$driver" "$dir/driver.c"
${CC:-cc} "$@" -Itests "$dir/driver.c" src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    -Wl,--gc-sections,--wrap=pthread_mutex_lock,--wrap=pthread_mutex_unlock -pthread -ldl -o "$dir/bench"
printf 'slots,scenario,rounds,cpu_us_round,cpu_us_first_lock\n'
for args in '16 full' '16 replace' '128 full' '128 replace' '1024 full' '1024 replace' '8192 full'; do
    "$dir/bench" $args 2>"$dir/stderr" || { cat "$dir/stderr" >&2; exit 1; }
done
