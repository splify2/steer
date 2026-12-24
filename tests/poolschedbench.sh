#!/bin/sh
# Same driver for the reference and candidate trees. One scenario per process.
set -eu
driver=$(realpath "$(dirname "$0")/poolschedbench.c")
cd "${1:-"$(dirname "$0")/.."}"
. ./build/sources.sh
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
cp "$driver" "$dir/driver.c"
${CC:-cc} "$@" -Itests "$dir/driver.c" src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c \
    $(profile_var PLATFORM_SRC) -Wl,--gc-sections -pthread -ldl -o "$dir/bench"
printf 'slots\tscenario\taccepted\tcpu_ns_per_probe\n'
for n in 16 128 1024 8192; do
    for sc in due mixed storm head tail; do "$dir/bench" "$n" "$sc"; done
done
