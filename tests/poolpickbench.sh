#!/bin/sh
# Usage: sh tests/poolpickbench.sh [path/to/core]. Reports thread CPU ns per
# choice with the real slot lock, no sockets or payload. Pin with taskset for A/B.
set -eu
driver=$(realpath "$(dirname "$0")/poolpickbench.c")
cd "${1:-"$(dirname "$0")/.."}"
. ./build/sources.sh
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -ffunction-sections -fdata-sections
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
# Put the driver outside either checkout so "tunnelmatch.c" uses the chosen
# reference's tests directory (and that fixture's normal production sources).
cp "$driver" "$dir/driver.c"
${CC:-cc} "$@" -Itests "$dir/driver.c" \
    -Wl,--gc-sections -pthread -ldl -o "$dir/bench"
printf 'slots\tstride\tby\tchoices\tcpu_ns_per_choice\tchecksum\n'
for topology in '1 1' '16 1' '128 1' '1024 1' '1024 31' '1024 0'; do
    set -- $topology
    for by in connection site; do "$dir/bench" "$1" "$2" "$by" 200000; done
done
