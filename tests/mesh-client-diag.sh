#!/bin/sh
# Mesh presence and configuration are reported independently of domain rules.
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
ip link add ztpeer type dummy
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
mesh = [c for c in checks if c['id'] == 'mesh_client_ingress']
assert len(mesh) == 2 and all(c['verdict'] == sys.argv[2] for c in mesh), mesh
assert all(any(n in c['what'] for c in mesh) for n in ('tailscale0', 'ztpeer')), mesh
if sys.argv[2] == 'note': assert all('Клиенты mesh-узлов' in c['why'] for c in mesh), mesh
PY
}

check '[br-lan]' true ok
check '[br-lan, tailscale0]' true ok
check '[br-lan]' false note
echo 'mesh-client-diag: enabled, explicitly selected, and disabled passed'
