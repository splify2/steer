#!/bin/sh
# Запуск после ext-test с тем же компилятором и исходниками wolfSSL/ngtcp2.
set -eu
cc=${CC:-cc}
b=${BUILD:-build}
w=$b/wolfssl-host
ng=$b/ngtcp2-host/libngtcp2-cc.a
lib=$w/libwolfssl-cc.a
"$cc" -O2 -Wall -Wextra -Werror -ffunction-sections -Wl,--gc-sections $(make -s print-inc) -o "$b/xspathmatch" tests/xspathmatch.c src/proto/xsteer/xspath.c
"$b/xspathmatch"
# shellcheck disable=SC2046
"$cc" -O2 -Wall -Wextra -DQC_WITH_SERVER -ffunction-sections -fdata-sections -Wl,--gc-sections \
    $(make -s print-inc) $(cat "$ng.cflags" "$lib.cflags") -Itests -o "$b/xsinterop" \
    tests/xsinterop.c tests/xsinterop-route.c tests/xsinterop-switch.c src/tunnel/tun.c src/proto/xsteer/xsroute.c \
    src/platform/platform.c src/platform/openwrt.c src/platform/android.c src/profile/profile.c \
    src/proto/xsteer/xsquic.c src/proto/xsteer/xschannel.c src/proto/xsteer/xsmesh.c src/proto/xsteer/xspath.c src/proto/xsteer/xsservice.c \
    src/proto/xsteer/xsprovider.c src/proto/xsteer/xscert.c src/proto/xsteer/xsconf.c src/proto/xsteer/xslink.c \
    src/proto/xsteer/xsstream.c src/proto/xsteer/xshake.c src/proto/xsteer/xsepoch.c \
    src/proto/xsteer/xswire.c src/proto/tls/chello.c src/proto/tls/reality.c \
    src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/h2.c \
    src/proto/quic/quic.c src/proto/quic/qcssl.c "$w/scrypto-cc.o" "$ng" "$lib" -lpthread
export XSTEER_C="$(realpath "$b/xsinterop")"
cd "${XSTEER_GO:-../xsteer-go}"
go test -count=1 -v -run '^TestInterop' ./hub
