#!/bin/sh
# Замер «до» и «после» одним текстом (tests/crypt/crbench.c): прежний слой на wolfSSL и свой, одним компилятором
# и одними флагами. Цифры для глаз, проверкой не служит и в make test не входит.
#
#     sh tests/crypt/bench.sh <исходники wolfSSL> [мс на замер]     с командами процессора
#     SOFT=1 sh tests/crypt/bench.sh …                              без них (wolfSSL — без ассемблера)
#
# Из окружения: CC, CFLAGS (по умолчанию -O2), BUILD, RUN — чем запускать чужую архитектуру (qemu-mipsel; времени
# эмулятора верить можно только как отношению, и то грубо).
set -eu
cd "$(dirname "$0")/../.."
SRC=${1:?нужны исходники wolfSSL}
MS=${2:-400}
CC=${CC:-cc}
CFLAGS=${CFLAGS:--O2}
D=${BUILD:-build/out}/crypt-bench
ASM=asm; [ -z "${SOFT:-}" ] || ASM=noasm
mkdir -p "$D"
[ -f "$D/libw-$ASM.a" ] || CC="$CC" CFLAGS="$CFLAGS" sh build/wolfssl/build.sh "$SRC" "$D/libw-$ASM.a" $ASM > "$D/wolfssl.log" 2>&1
# shellcheck disable=SC2046,SC2086
$CC $CFLAGS -Isrc/lib -Itests $(cat "$D/libw-$ASM.a.cflags") -o "$D/before" tests/crypt/crbench.c tests/crypt/scrypto_wolfssl.c \
    "$D/libw-$ASM.a" -lpthread -lm
# shellcheck disable=SC2086
$CC $CFLAGS -DCRBENCH_OWN -Isrc/lib -Itests -Isrc/crypt -o "$D/after" tests/crypt/crbench.c src/lib/scrypto.c \
    src/crypt/*.c -lpthread
${RUN:-} "$D/before" "$MS" > "$D/before.txt"
SC_BENCH_SOFT=${SOFT:-} ; export SC_BENCH_SOFT
[ -n "$SC_BENCH_SOFT" ] || unset SC_BENCH_SOFT
${RUN:-} "$D/after" "$MS" > "$D/after.txt"
paste "$D/before.txt" "$D/after.txt" | awk -F'\t' '{ printf "%-28s %9s %9s %s\n", $1, $2, $5, $3 }'
