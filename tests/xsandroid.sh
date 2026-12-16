#!/bin/sh
# Проверка без Soong. Те же исходники и статические библиотеки, что в образе.
set -eu
. build/sources.sh
b=${BUILD:-build}
w=${STEER_WOLFSSL:-$b/wolfssl-host/src}
ng=${STEER_NGTCP2:-$b/ngtcp2-host/src}
bin=${ANDROID_NDK_HOME:?укажите каталог NDK}/toolchains/llvm/prebuilt/linux-x86_64/bin
arch=${ARCH:-aarch64}
out=$b/ndk/xs-$arch
export CC="$bin/$arch-linux-android${API:-28}-clang" AR="$bin/llvm-ar"
export CFLAGS="-O2 -fPIC -ffunction-sections -fdata-sections"
mkdir -p "$out"
if [ ! -f "$w/wolfssl/ssl.h" ]; then
    [ -z "${STEER_WOLFSSL:-}" ] && sh build/wolfssl/fetch.sh "$w" || exit 1
fi
if [ ! -f "$ng/lib/ngtcp2_brutal.c" ]; then
    [ -z "${STEER_NGTCP2:-}" ] && sh build/ngtcp2/fetch.sh "$ng" || exit 1
fi
sh build/ngtcp2/build.sh list "$ng" | LC_ALL=C sort > "$out/ngtcp2.list"
sed -n 's/^ *"\(.*\.c\)",$/\1/p' build/ngtcp2/Android.bp | LC_ALL=C sort > "$out/android.list"
diff -u "$out/ngtcp2.list" "$out/android.list"
api="awg_run_fd amnezia_import amnezia_free xs_run_fd xs_run_fd_ex xs_fd_bootstrap xs_fd_enroll xs_fd_nodes xs_fd_probe xs_fd_initial xs_fd_select xs_fd_refresh xs_fd_network_changed xs_fd_new xs_fd_free qc_open_prepared"
keep=
for sym in $api; do keep="$keep -Wl,-u,$sym"; done
sh build/wolfssl/build.sh "$w" "$out/libwolfssl.a"
sh build/ngtcp2/build.sh "$ng" "$w" "$out/libngtcp2.a"
"$CC" $CFLAGS -static -Wl,--gc-sections $keep \
    $(profile_var PROFILE_DEFS_android) $(profile_var THIRD_DEFS) $(make -s print-inc) \
    $(cat "$out"/*.a.cflags) $(profile_src android) "$out/libngtcp2.a" "$out/libwolfssl.a" \
    -lm -ldl -o "$out/steerd"
"$bin/llvm-nm" "$out/steerd" > "$out/symbols"
for sym in $api; do grep -E " T $sym$" "$out/symbols"; done
