#!/bin/sh
# Private, separate from the seed. Called only with an explicit source checkout.
set -eu
arch=${1:?architecture}; target=${2:?target}; cpu=${3:?cpu}; s2p=${S2P:-$(command -v s2p || echo ../plugin-sdk/bin/s2p)}
[ "${STEER_RELEASE:-0}" != 1 ] || : "${S2P_KEY:?для выпуска нужен S2P_KEY}"
# pack-s2p.sh выбирает (при первой сборке создаёт) ключ семени до этого этапа.
key=${S2P_KEY:-build/s2p-testkey/test.sec}
src=$(cd "${RECHECK_SRC:?}" && pwd); ver=$(cat "$src/VERSION")
case "$ver" in ''|*[!0-9.]*) echo 'invalid ReCheck VERSION' >&2; exit 2;; esac
case "$arch" in x86_64) apkarch=x86_64; goarch=amd64;; aarch64_cortex-a53) apkarch=aarch64; goarch=arm64;; *) echo "ReCheck: unsupported arch $arch" >&2; exit 2;; esac
libs="build/libs/$arch/plugins/recheck/bin"; stage="build/s2p-stage/$arch/recheck"
mkdir -p "$libs" out-private
rm -rf "$stage"; mkdir -p "$stage/bin" "$stage/licenses"
# Signed Alpine target headers and matching shared link libraries, not a router SDK.
# Mount only sources read-only, build in container scratch; no changes to RECHECK_SRC.
docker run --rm --network=host --entrypoint sh -v "$src:/source:ro" -v "$PWD/$libs:/out" \
    -e "CC=zig cc -target $target -mcpu=$cpu" -e "ARCH=$apkarch" -e "OWNER=$(id -u):$(id -g)" \
    "${STEER_BUILDER_IMAGE:-steer-builder:wolfssl}" -ec '
    apk --arch "$ARCH" --root /tmp/sys --initdb --no-scripts --keys-dir "/usr/share/apk/keys/$ARCH" \
      --repositories-file /etc/apk/repositories add --no-cache openssl-dev
    mkdir /tmp/b; cd /tmp/b; cp -R /source/Makefile /source/src /source/vendor .
    make live CC="$CC" CPPFLAGS="-Isrc -I/tmp/sys/usr/include -DRECHECK_REQUIRE_QUIC_CLIENT=1" \
      CFLAGS="-Os -std=c11 -ffunction-sections -fdata-sections" LDFLAGS="-Wl,--gc-sections -s" \
      TLS_FLAGS="-L/tmp/sys/usr/lib -L/tmp/sys/lib -lssl -lcrypto"
    cp build/steer-dpi-live /out/steer-dpi-live; chown "$OWNER" /out/steer-dpi-live'
GOCACHE="${GOCACHE:-$PWD/build/recheck-gocache}" CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -ldflags='-s -w' -o "$libs/adapter" tools/recheck-helper/main.go tools/recheck-helper/panel.go
cp -R plugins/recheck/. "$stage/"; sed -i "s/@VERSION@/$ver/" "$stage/plugin.json"
cp "$libs/adapter" "$libs/steer-dpi-live" "$stage/bin/"
cp "$(go env GOROOT)/LICENSE" "$stage/licenses/go-BSD.txt"
cp "$src/integration/steer/COPYING" "$stage/licenses/adapter-GPL-3.0.txt"
# Preserve third-party notices (including newer private source trees with a catalog).
(cd "$src" && find vendor -type f \( -iname 'license*' -o -iname 'notice*' -o -name COPYING \) -exec cp --parents '{}' "$OLDPWD/$stage/licenses/" \;)
"$s2p" build "$stage" --arch "$arch" --key "$key" -o out-private
