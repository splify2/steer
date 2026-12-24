#!/bin/sh
# Собрать и прогнать refdiff: свой слой против прежнего на wolfSSL, в одном процессе.
#
#     sh tests/crypt/refdiff.sh <исходники wolfSSL> [кругов] [зерно]        CC, CFLAGS, BUILD, ASM=asm|noasm
set -eu
cd "$(dirname "$0")/../.."
SRC=${1:?нужны исходники wolfSSL}; shift
CC=${CC:-cc}
CFLAGS=${CFLAGS:--O2 -g}
ASM=${ASM:-asm}
D=${BUILD:-build/out}/refdiff
mkdir -p "$D"
[ -f "$D/libw-$ASM.a" ] || CC="$CC" CFLAGS="-O2" sh build/wolfssl/build.sh "$SRC" "$D/libw-$ASM.a" "$ASM" > "$D/wolfssl.log" 2>&1
# shellcheck disable=SC2046,SC2086
$CC $CFLAGS -Isrc/lib $(cat "$D/libw-$ASM.a.cflags") -c -o "$D/ref.o" tests/crypt/scrypto_wolfssl.c
nm -g --defined-only "$D/ref.o" | awk '$3 ~ /^sc_/ { r = $3; sub(/^sc_/, "ref_", r); print $3, r }' > "$D/names"
objcopy --redefine-syms="$D/names" "$D/ref.o"
# shellcheck disable=SC2086
$CC $CFLAGS -Wall -Wextra -Wno-unused-const-variable -Isrc/lib -Itests -o "$D/refdiff" tests/crypt/refdiff.c src/lib/scrypto.c src/crypt/cr_*.c \
    "$D/ref.o" "$D/libw-$ASM.a" -lpthread -lm
"$D/refdiff" "$@"
