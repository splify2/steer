#!/bin/sh
# The resolver can intercept mesh DNS even when LAN channels do not select that interface.
set -eu
BIN=$(realpath "$1")
for tool in ip nft python3 unshare; do
    command -v "$tool" >/dev/null 2>&1 || { echo "mesh-client-diag: no $tool, skipped"; exit 0; }
done
if [ "$#" = 1 ]; then
    unshare -n true 2>/dev/null || { echo "mesh-client-diag: network namespace unavailable, skipped"; exit 0; }
    exec unshare -n sh "$0" "$BIN" inside
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ip link set lo up
ip link add tailscale0 type dummy
ip link set tailscale0 up
ip link add br-lan type dummy
ip link set br-lan up
ip link add vpn0 type dummy
ip link set vpn0 up
printf 'mesh.test\n' > "$work/domains"

check() {
    devices=$1
    mesh=$2
    expected=$3
    cat > "$work/spec.yaml" <<EOF
version: 2
lan: { devices: $devices }
dns: { mesh_clients: $mesh }
lists:
  mesh: { domains_file: "$work/domains" }
outputs:
  vpn: { kind: interface, device: vpn0 }
rules:
  - { name: mesh, to: [mesh], out: vpn }
EOF
    "$BIN" apply --spec "$work/spec.yaml" --state-dir "$work/state" >/dev/null
    "$BIN" diag --spec "$work/spec.yaml" --state-dir "$work/state" > "$work/diag.json" || :
    python3 - "$work/diag.json" "$expected" <<'PY'
import json
import sys
with open(sys.argv[1]) as f:
    checks = json.load(f)["checks"]
warning = [check for check in checks if check["id"] == "mesh_client_ingress"]
assert len(warning) == int(sys.argv[2]), warning
if warning:
    assert "tailscale0" in str(warning[0]), warning
PY
}

check '[br-lan]' true 1
check '[br-lan, tailscale0]' true 0
check '[br-lan]' false 0
echo 'mesh-client-diag: missing, selected, and DNS disabled passed'
