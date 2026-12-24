#!/bin/sh
# Offline. Default: differential check. --bench BASE: alternating A/B using
# this driver for both trees. Optionally pin the whole script with taskset.
set -eu
here=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
cp "$here/tests/poolspare.c" "$dir/driver.c"  # Resolve the fixture from the measured tree.
build_one() (
    cd "$1"; binary=$2; . ./build/sources.sh
    set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
    for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
    ${CC:-cc} "$@" -Itests "$dir/driver.c" src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) -Wl,--gc-sections -pthread -ldl -o "$binary"
)
build_one "$here" "$dir/B"
if [ "$#" = 0 ]; then "$dir/B"; exit; fi
[ "$#" = 2 ] && [ "$1" = --bench ] || { echo 'usage: poolspare.sh [--bench BASE]' >&2; exit 2; }
build_one "$2" "$dir/A"
"$dir/A"; "$dir/B"
# stride=0: none; stride=n: one. churn=1: invalidate per pick; 2: eager control.
echo 'rep tree n stride churn calls cpu_ns_per_call checksum'
for rep in 1 2 3 4 5 6; do
    order='A B'; [ $((rep%2)) = 1 ] || order='B A'
    for args in '1 1 0 4000000' '4 1 0 4000000' '7 1 0 4000000' '16 1 0 4000000' '16 16 0 1000000' '4 2 1 4000000' \
        '1024 31 0 100000' '65536 1 0 600000' '65536 2 0 600000' '65536 64 0 200000' '65536 65536 0 2500' '65536 0 0 2500' \
        '65536 1 1 600000' '65536 2 1 600000' '65536 65536 1 500' '65536 1 2 500'; do
        sum=''
        for tree in $order; do
            row=$("$dir/$tree" $args)
            printf '%s %s %s\n' "$rep" "$tree" "$row"
            [ -z "$sum" ] || [ "$sum" = "${row##* }" ] || { echo 'A/B checksum mismatch' >&2; exit 1; }
            sum=${row##* }
        done
    done
done
