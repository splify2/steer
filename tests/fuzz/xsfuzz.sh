#!/bin/sh
# libFuzzer по разборам xsteer: сборка, корпуса, прогон.
#   sh tests/fuzz/xsfuzz.sh [секунд на цель, по умолчанию 600]
# Нужен clang с libFuzzer и исходники wolfSSL (build/wolfssl/fetch.sh).
set -eu
cd "$(dirname "$0")/../.."
secs=${1:-600}
out=${FUZZ_OUT:-build/fuzz}
mkdir -p "$out" build/wolfssl-host
WSRC="${STEER_WOLFSSL:-build/wolfssl-host/src}"
[ -f "$WSRC/wolfssl/wolfcrypt/settings.h" ] || sh build/wolfssl/fetch.sh "$WSRC"
WLIB=build/wolfssl-host/libwolfssl-clang.a
CC=clang AR=ar CFLAGS="-O1 -g" STEER_WOLFSSL_DEFS="-DSTEER_WOLFSSL_SERVER" sh build/wolfssl/build.sh "$WSRC" "$WLIB" asm
. build/sources.sh
INC="$(for d in $(profile_var INC_DIRS); do printf -- '-I%s ' "$d"; done) $(profile_var THIRD_DEFS)"
SAN="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=undefined"
# shellcheck disable=SC2086
clang $SAN -w $INC $(cat "$WLIB.cflags") -c src/lib/scrypto.c -o build/wolfssl-host/scrypto-fuzz.o
XS="src/proto/xsteer/xshake.c src/proto/tls/chello.c src/proto/xsteer/xswire.c src/proto/tls/reality.c \
    src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/h2.c"
EXTRA="src/proto/xsteer/xspath.c src/proto/xsteer/xsqos.c src/proto/xsteer/xsprovider.c src/proto/xsteer/xsroute.c src/proto/xsteer/xsconf.c src/proto/xsteer/xscert.c src/proto/xsteer/xsstream.c src/proto/xsteer/xsepoch.c src/proto/xsteer/xschannel.c"
LIBS="build/wolfssl-host/scrypto-fuzz.o $WLIB -lpthread"
# shellcheck disable=SC2086
clang $SAN -w $INC -Isrc -DXS_SEEDS -o "$out/xs-seeds" tests/fuzz/xsfuzz.c $XS $EXTRA $LIBS
for t in HELLO RESPONSE WIRE; do
    # shellcheck disable=SC2086
    clang $SAN -fsanitize=fuzzer -w $INC -Isrc -DFUZZ_XS_$t -o "$out/fuzz-xs-$(echo $t | tr A-Z a-z)" \
        tests/fuzz/xsfuzz.c $XS $EXTRA $LIBS
done
mkdir -p "$out/corpus/xs-hello" "$out/corpus/xs-response" "$out/corpus/xs-wire"
"$out/xs-seeds" "$out/corpus/xs-hello" "$out/corpus/xs-response"
[ "$secs" = 0 ] && exit 0
for t in hello response wire; do
    mkdir -p "$out/art/xs-$t"
    "$out/fuzz-xs-$t" -max_total_time="$secs" -max_len=12000 -timeout=10 -rss_limit_mb=2048 \
        -artifact_prefix="$out/art/xs-$t/" -print_final_stats=1 "$out/corpus/xs-$t" > "$out/log-xs-$t.txt" 2>&1 &
done
wait
grep -l "ERROR\|deadly\|SUMMARY" "$out"/log-xs-*.txt || echo "xsfuzz: находок нет"
