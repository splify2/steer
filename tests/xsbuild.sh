#!/bin/sh
# Одинаковые библиотеки для стенда в памяти и сетевых прогонов.
# Отсутствие исходников — отказ цели, пропусков тестов здесь нет.
set -eu
b=${BUILD:-build}
w=${STEER_WOLFSSL:-$b/wolfssl-host/src}
ng=${STEER_NGTCP2:-$b/ngtcp2-host/src}
mkdir -p "$b/wolfssl-host" "$b/ngtcp2-host"
if [ ! -f "$w/wolfssl/wolfcrypt/settings.h" ]; then
    [ -z "${STEER_WOLFSSL:-}" ] && sh build/wolfssl/fetch.sh "$w" || exit 1
fi
if [ ! -f "$ng/lib/ngtcp2_brutal.c" ]; then
    [ -z "${STEER_NGTCP2:-}" ] && sh build/ngtcp2/fetch.sh "$ng" || exit 1
fi
export CC=${CC:-cc} AR=${AR:-ar}
lib=$b/wolfssl-host/libwolfssl-cc.a
CFLAGS="-O2 -g" STEER_WOLFSSL_DEFS="-DWOLFSSL_CERT_GEN -DWOLFSSL_CERT_EXT -DSTEER_WOLFSSL_SERVER" \
    sh build/wolfssl/build.sh "$w" "$lib" asm
"$CC" -O2 $(make -s print-inc) $(cat "$lib.cflags") -c src/lib/scrypto.c -o "$b/wolfssl-host/scrypto-cc.o"
CFLAGS="-O2 -g" sh build/ngtcp2/build.sh "$ng" "$w" "$b/ngtcp2-host/libngtcp2-cc.a"
LIBS="-lpthread -ldl -lm" WOLFSSL_DIR="$w" NGTCP2_DIR="$ng" \
    sh build/build-libs.sh "$b/libs-host" "$(cat VERSION)" libs-test
