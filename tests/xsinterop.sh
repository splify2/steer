#!/bin/sh
# Запуск после ext-test с тем же компилятором и исходниками wolfSSL/ngtcp2.
set -eu
cc=${CC:-cc}
io=
target=xsinterop
main=tests/xsinterop.c
if [ "${1:-}" = memory ]; then
    io="-DXS_MEMORY tests/xsmemory-io.c tests/xsquic-io.c -Wl,--wrap=send,--wrap=socket,--wrap=bind,--wrap=connect,--wrap=getsockname,--wrap=sendto,--wrap=sendmsg,--wrap=recvmmsg,--wrap=sendmmsg"
    io="$io -DSTEER_XS_QUIC -Wl,--wrap=getsockopt,--wrap=qc_close src/proto/xsteer/xsclient.c src/proto/xsteer/xsqos.c src/proto/xsteer/xsconn.c"
    io="$io src/proto/obfs/obfs.c src/lib/evline.c src/lib/jsonw.c src/plugkit/plugkit.c src/plugkit/pkjson.c"
    io="$io src/proto/xsteer/xsbootstrap.c src/proto/xsteer/xsinvite.c src/proto/tls/httpc.c src/proto/tls/roots.c"
    target=xsmemory
    if [ "${2:-}" != perf ]; then io="$io -Wl,--wrap=xs_datagram_seal"; fi
    if [ "${2:-}" = perf ]; then
        target=libs-host/xsperf-memory
        main=tests/xsperf.c
        io="$io -Wl,--wrap=qc_stats_get,--wrap=ngtcp2_conn_get_conn_info2_versioned"
        if grep -q 'struct xs_fd_drops' src/proto/xsteer/xsfd.h; then io="$io -DXS_PERF_STATS"; fi
    fi
fi
b=${BUILD:-build}
w=$b/wolfssl-host
ng=$b/ngtcp2-host/libngtcp2-cc.a
lib=$w/libwolfssl-cc.a
. build/sources.sh
# shellcheck disable=SC2046
"$cc" -O2 -Wall -Wextra -DQC_WITH_SERVER -DXS_INTEROP -Wno-unused-function -ffunction-sections -fdata-sections -Wl,--gc-sections \
    $(make -s print-inc) $(cat "$ng.cflags" "$lib.cflags") -Itests -o "$b/$target" \
    "$main" tests/hubmatch.c $io src/tunnel/tun.c src/proto/xsteer/xsroute.c \
    src/platform/platform.c src/platform/openwrt.c src/platform/android.c src/profile/profile.c \
    src/proto/xsteer/xsquic.c src/proto/xsteer/xschannel.c src/proto/xsteer/xsmesh.c src/proto/xsteer/xspath.c src/proto/xsteer/xsservice.c \
    src/proto/xsteer/xsprovider.c src/proto/xsteer/xscert.c src/proto/xsteer/xsconf.c src/proto/xsteer/xslink.c \
    src/proto/xsteer/xsstream.c src/proto/xsteer/xshake.c src/proto/xsteer/xsepoch.c \
    src/proto/xsteer/xswire.c src/proto/tls/chello.c src/proto/tls/reality.c \
    src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/h2.c \
    $(profile_var QUIC_ENGINE_SRC) $(profile_var TLSC_SRC) tests/qcssl_server.c "$w/scrypto-cc.a" "$ng" "$lib" -lpthread -ldl
if [ "${2:-}" = perf ]; then
    export XS_PERF="$(realpath "$b/$target")"
    exec python3 tests/xsmemory.py
fi
export XSTEER_C="$(realpath "$b/$target")"
[ "${1:-}" != build ] || exit 0
if [ "$target" = xsmemory ]; then
    [ "${2:-}" != build ] || exit 0
    exec python3 tests/xsmemory.py
fi
cd "${XSTEER_GO:-../xsteer-go}"
go test -count=1 -v -run '^TestInterop' ./hub
