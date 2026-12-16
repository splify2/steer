#!/bin/sh
# D2. The upstream module is extracted only into the disposable oracle build.
set -eu
archive=${1:?supply HYSTERIA_SOURCE pointing to the pinned codeload archive}
ng=${2:?ngtcp2 archive}
wolf=${3:?server wolfSSL archive}
host=${4:?managed host}
minimal=${5:?minimal host}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
hash=30463a447763acb803f2ff9d2a932d619af05bea8ddd0c74fbe3f032ebac3d9e
test "$(sha256sum < "$archive" | cut -d' ' -f1)" = "$hash" || {
    echo 'Unexpected Hysteria source archive digest' >&2
    exit 2
}
tar --no-same-owner -xzf "$archive" --strip-components=1 -C "$work" \
    hysteria-c2b181e0b0e72b077e4b0b7297735af14d1f9929/core
cp tests/hy2_adapter_client.go "$work/core/"
(cd "$work/core" && GOWORK=off go build -mod=readonly -trimpath -buildvcs=false -o "$work/client" hy2_adapter_client.go)
sh tests/hy2_adapter_build.sh "$ng" "$wolf" "$work"
sh tests/hy2_datagram_build.sh "$work"
python3 -B experimental/provider/hy2_adapter_test.py --host "$work/hy2-adapter" --client "$work/client"
python3 -B experimental/provider/prototype_hy2_test.py --host "$host" --minimal-host "$minimal" \
    --client "$work/client" --expect-udp
python3 -B experimental/provider/prototype_hy2_udp_test.py --host "$host" --client "$work/client"
python3 -B experimental/provider/hy2_loss_test.py --host "$host" --client "$work/client"
