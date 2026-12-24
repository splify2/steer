#!/bin/sh
# Стенд удалённого доступа: собирает build/xsremote — команду xsteer-remote без ядра — на тех же
# библиотеках, что стенд совместимости (tests/xsinterop.sh), и печатает путь к нему. Сквозной
# прогон (нода на Go, этот клиент, помощник и браузер) запускает luci-app-steer ci/remote-e2e.sh.
# STEER_NGTCP2 — готовые исходники вместо скачивания (как у tests/xsbuild.sh).
set -eu
cc=${CC:-cc}
b=${BUILD:-build}
w=$b/wolfssl-host
ng=$b/ngtcp2-host/libngtcp2-cc.a
. build/sources.sh
mkdir -p "$w" "$b/ngtcp2-host"
if [ ! -f "$ng" ] || [ ! -f "$w/scrypto-cc.a" ]; then
    ns=${STEER_NGTCP2:-$b/ngtcp2-host/src}
    [ -f "$ns/lib/ngtcp2_conn.c" ] || sh build/ngtcp2/fetch.sh "$ns"
    CC="$cc" sh build/crypt.sh "$w/scrypto-cc.a" -O2
    CC=$cc AR=${AR:-ar} CFLAGS="-O2 -g" sh build/ngtcp2/build.sh "$ns" "$ng" >&2
fi
# shellcheck disable=SC2046
"$cc" -O2 -Wall -Wextra -Wno-unused-function -ffunction-sections -fdata-sections -Wl,--gc-sections \
    $(make -s print-inc) $(cat "$ng.cflags") -Itests -o "$b/xsremote" \
    tests/xsremote-main.c src/proto/xsteer/xsremote.c src/proto/xsteer/xsrnoise.c src/plugkit/pkjson.c src/lib/jsonw.c \
    src/tunnel/tun.c src/proto/xsteer/xsroute.c \
    src/platform/platform.c src/platform/openwrt.c src/platform/android.c src/profile/profile.c \
    src/proto/xsteer/xsquic.c src/proto/xsteer/xschannel.c src/proto/xsteer/xsmesh.c src/proto/xsteer/xspath.c src/proto/xsteer/xsservice.c \
    src/proto/xsteer/xsprovider.c src/proto/xsteer/xscert.c src/proto/xsteer/xsconf.c src/proto/xsteer/xslink.c \
    src/proto/xsteer/xsstream.c src/proto/xsteer/xshake.c src/proto/xsteer/xsepoch.c \
    src/proto/xsteer/xswire.c src/proto/tls/chello.c src/proto/tls/reality.c \
    src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/h2.c \
    $(profile_var QUIC_ENGINE_SRC) $(profile_var TLSC_SRC) "$w/scrypto-cc.a" "$ng" -lpthread -ldl
realpath "$b/xsremote"
