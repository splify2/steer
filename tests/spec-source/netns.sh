#!/bin/sh
# make spec-source-netns-test запускает стенд в отдельном сетевом пространстве.
set -eu
bin=${1:?нужен путь к steer}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
export STEER_SOCKET="$tmp/unused.sock" STEER_PLUGINS_ROOT="$tmp/plugins" STEER_PLUGINS_ETC="$tmp/etc"
ip link set lo up
ip link add br-lan type dummy
ip link set br-lan up
printf '203.0.113.0/24\n' > local.lst
cat > before.yaml <<'SPEC'
version: 2
dns: {mode: realip}
lists: {local: {prefixes_file: ./local.lst}}
outputs: {drop: {kind: block}}
rules: [{enabled: true, to: local, out: drop}]
SPEC
"$bin" spec source --json --spec before.yaml > spec.yaml
for spec in before.yaml spec.yaml; do
    "$bin" apply --dry-run --spec "$spec" --state-dir "$tmp/state" > "$spec.nft"
done
cmp before.yaml.nft spec.yaml.nft
grep -qF 203.0.113.0/24 spec.yaml.nft
nft --check --file spec.yaml.nft
echo 'spec-source-netns: ruleset совпал и принят nft --check'
