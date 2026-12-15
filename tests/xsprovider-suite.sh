#!/bin/sh
# Запуск из корня steer после ext-test.sh. Только локальные сокеты.
set -eu
b=${BUILD:-build}
go_src=${XSTEER_GO:-../xsteer-go}
tmp=$(mktemp -d)
trap 'rm -f "$tmp/xsteer-go"; rmdir "$tmp"' EXIT
(cd "$go_src" && go build -o "$tmp/xsteer-go" ./cmd/xsteer)
if [ "${1:-}" != memory ]; then sh tests/xsinterop.sh; fi
host=$(realpath "$b/libs-host")
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
plugin=$host/plugins/xsteer/bin/xsteer
sh tests/xscheck-secret.sh "$plugin" "$tmp/xsteer-go"
python3 tests/xsnames.py "$plugin" "$tmp/xsteer-go"
if [ "${1:-}" != memory ]; then python3 tests/xsprovider-cli.py "$plugin" "$tmp/xsteer-go"; fi
