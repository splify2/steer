#!/bin/sh
# Execute only in the temporary v2.7 host with Protocols overlays.
set -eu
: "${WOLFSSL_LIBRARY:?}" "${NGTCP2_LIBRARY:?}" "${XSTEER_GO:?}"
mkdir -p build/wolfssl-host build/ngtcp2-host
for suffix in '' .cflags; do
    cp "$WOLFSSL_LIBRARY$suffix" "build/wolfssl-host/libwolfssl-cc.a$suffix"
    cp "$NGTCP2_LIBRARY$suffix" "build/ngtcp2-host/libngtcp2-cc.a$suffix"
done
. build/sources.sh
CC=${CC:-cc}
STEER_INC="$(for d in $(profile_var INC_DIRS); do printf -- '-I%s ' "$d"; done) $(profile_var THIRD_DEFS)"
KINDS_SRC="$(for f in $(profile_var KINDS_BASE_SRC); do [ "$f" = src/kinds/awg.c ] || printf '%s ' "$f"; done)"
MODEL_SRC="$(profile_var MODEL_SRC)"
BUILD=build
$CC -O2 -g $STEER_INC $(cat "$WOLFSSL_LIBRARY.cflags") -c src/lib/scrypto.c -o "$BUILD/wolfssl-host/scrypto-cc.o"
CRYPTO="$BUILD/wolfssl-host/scrypto-cc.o $WOLFSSL_LIBRARY"
echo "D4: собираю и прогоняю pxmatch..."
$CC -O1 -g $STEER_INC -Itests -o "$BUILD/pxmatch" tests/pxmatch.c \
	src/proto/proxy/pxwire.c src/proto/proxy/pxsub.c \
	src/proto/vless/sublink.c src/proto/vless/sub.c src/proto/vless/vless_proto.c \
	src/proto/transport/trpath.c $CRYPTO -lpthread
"$BUILD/pxmatch"
echo "D4: собираю pxprobe и прогоняю run-proxy.sh (прокси против Xray-core)..."
$CC -O1 -g $STEER_INC -o "$BUILD/pxprobe" tests/pxprobe.c \
	src/proto/proxy/pxwire.c src/proto/proxy/pxsub.c src/proto/proxy/pxdial.c src/proto/proxy/pxtrojan.c \
	src/proto/proxy/pxss.c src/proto/proxy/pxsocks.c src/proto/proxy/pxhttp.c src/proto/proxy/pxvmess.c \
	src/proto/vless/sublink.c src/proto/vless/sub.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
	src/proto/vless/client.c \
	src/proto/transport/transport.c src/proto/transport/trsec.c src/proto/tls/ech.c \
	src/proto/transport/trgrpc.c src/proto/transport/trxhttp.c src/proto/transport/trxmux.c src/proto/transport/trdial.c src/proto/tls/roots.c \
	src/proto/transport/trupgrade.c src/proto/transport/trws.c src/proto/transport/trpath.c \
	src/proto/transport/trvenc.c \
	src/tunnel/tun.c src/tunnel/rtx.c src/proto/tls/chello.c src/proto/tls/tls13.c src/proto/tls/certverify.c \
	src/proto/tls/reality.c src/proto/tls/h2.c \
	src/lib/jsonw.c src/lib/evline.c \
	$MODEL_SRC $KINDS_SRC $CRYPTO -lpthread
BUILD="$BUILD" sh tests/run-proxy.sh
# Exercise the C client and hub handshake with split support, including old peers.
$CC -O2 $STEER_INC -DXS_FAULT_TEST -Wl,--wrap=xc_random,--wrap=sc_hash_init -o "$BUILD/xsloop" tests/xsloop.c \
    src/proto/xsteer/xshake.c src/proto/tls/chello.c src/proto/xsteer/xswire.c src/proto/tls/reality.c \
    src/proto/tls/tls13.c src/proto/tls/certverify.c src/proto/tls/h2.c $CRYPTO -lpthread
"$BUILD/xsloop"
sh tests/xsinterop.sh
