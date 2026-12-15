#!/bin/sh
# From steer/: S2P=/path/to/s2p sh tests/providermanifestmatch.sh build/steerd-pm
# Use the manager build produced by pluginmgrmatch.sh / make ext-test.
set -eu

BIN=${1:?pass the path to steerd with the plugin manager}
SDK=${SDK:-../plugin-sdk}
S2P=${S2P:-"$SDK/bin/s2p"}
manifest="$SDK/cmd/s2p/testdata/provider-v1/plugin.json"
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT

export STEER_PLUGIN_DIR="$T/root" STEER_PLUGIN_ETC="$T/etc"
export STEER_PLUGIN_KEYS="$T/keys" STEER_PLUGIN_SEED="$T/seed"
export STEER_PLUGIN_RUN="$T/run" STEER_PLUGIN_TMP="$T/tmp" STEER_PLUGIN_KEEPD="$T/keepd"
export STEER_PLUGIN_ARCH=x86_64 STEER_PLUGIN_AUTO=0
export STEER_SOCKET="$T/none.sock" STEER_PLUGIN_SPEC="$T/spec.yaml"
export STEER_PLUGIN_PANEL_DIR="$T/nopanel" STEER_PLUGIN_SYSROOT="$T/sys"
mkdir -p "$T"/draft "$T"/legacy "$T"/base "$T"/root "$T"/etc "$T"/keys "$T"/seed "$T"/run "$T"/tmp
cp "$manifest" "$T/draft/plugin.json"
# Same ID, version and package arch for the schema 1 control; the baseline
# installs an older version of that ID so the rejected update has state at risk.
python3 - "$T" <<'PY'
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
d = json.loads((root / "draft/plugin.json").read_bytes())
d["schema"] = 1
d["compat"] = {"steer-api": "^1.0"}
del d["providers"]
(root / "legacy/plugin.json").write_text(json.dumps(d), encoding="utf-8")
d["version"] = "0.0.1"
(root / "base/plugin.json").write_text(json.dumps(d), encoding="utf-8")
PY
mkdir -p "$T/keys/plugins"
"$S2P" keygen -o "$T/signer" >/dev/null
cp "$T/signer.pub" "$T/keys/plugins/"
for kind in draft legacy base; do
    "$S2P" build "$T/$kind" --key "$T/signer.sec" -o "$T/$kind-pkg"
done
draft="$T/draft-pkg/provider-a3-fixture-0.1.0-x86_64.s2p"
"$S2P" verify "$draft" --pub "$T/signer.pub"

install() { "$BIN" plugin install --file "$1" --json; }
install "$T/base-pkg/provider-a3-fixture-0.0.1-x86_64.s2p" > "$T/base-result.json"
cp -a "$T/root" "$T/root.before"
cp "$T/etc/state.json" "$T/state.before"

rc=0
install "$draft" > "$T/rejected.json" || rc=$?
cat "$T/rejected.json"
[ "$rc" -eq 1 ]
python3 - "$T/rejected.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["code"] == "plugin.manifest_new_schema", d
assert d["args"]["id"] == "provider-a3-fixture", d
PY
diff -r --no-dereference --exclude=.stage "$T/root.before" "$T/root"
cmp "$T/state.before" "$T/etc/state.json"
echo "providermanifestmatch: schema 2 rejected; installed tree and state.json unchanged"

install "$T/legacy-pkg/provider-a3-fixture-0.1.0-x86_64.s2p" > "$T/legacy-result.json"
cmp "$T/legacy/plugin.json" "$T/root/provider-a3-fixture/plugin.json"
python3 - "$T/etc/state.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as f:
    d = json.load(f)
assert d["plugins"]["provider-a3-fixture"]["version"] == "0.1.0", d
PY
echo "providermanifestmatch: schema 1 control installed"
