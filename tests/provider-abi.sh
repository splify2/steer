#!/bin/sh
# Linux x86_64. Используем выпущенный менеджер из сборки A2 без установки.
set -eu
base=${1:?укажите BASELINE с baseline.json и rollback.tar из release-baseline-test}
sdk=${SDK:-$(cd ../plugin-sdk && pwd)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
python3 - "$base" "$work" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
import tarfile

base, target = map(Path, sys.argv[1:])
meta = json.loads((base / "baseline.json").read_text())
bundle = base / "rollback.tar"
if (meta["commit"] != "c635ca338fc07961d298f702c57d61bad4a58e23" or
        hashlib.sha256(bundle.read_bytes()).hexdigest() != meta["rollback"]):
    raise SystemExit("A2 release or archive mismatch")
with tarfile.open(bundle) as tar:
    tar.extractall(target, filter="data")
PY
(cd "$sdk" && go test -count=1 -run '^TestProviderManifestDraft$' ./cmd/s2p &&
    go build -o "$work/s2p" ./cmd/s2p)
# У Cargo могут появиться Cargo.lock и target. Исходный SDK не меняется.
mkdir -p "$work/experimental"
cp -R "$sdk/include" "$work/include"
rust="$work/experimental/provider-rust"
mkdir "$rust"
cp -R "$sdk/experimental/provider-rust/src" "$sdk/experimental/provider-rust/Cargo.toml" \
    "$sdk/experimental/provider-rust/Makefile" "$sdk/experimental/provider-rust/"*.c \
    "$sdk/experimental/provider-rust/compare_layout.py" "$rust/"
(cd "$rust" && make check && cargo test --offline)
make -C experimental/provider SDK="$sdk" BUILD="$work/checks" \
    "$work/checks/admission-test" "$work/checks/operations-test" "$work/checks/lifecycle-test"
for test in admission operations lifecycle; do "$work/checks/$test-test"; done
SDK="$sdk" S2P="$work/s2p" LD_LIBRARY_PATH="$work/shared" \
    sh tests/providermanifestmatch.sh "$work/shared/steerd"
