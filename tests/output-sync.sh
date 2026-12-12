#!/bin/sh
# Только нативная динамическая сборка стенда. fit и srs-read исполняет steerd.
set -eu
BIN="${STEERD:-./build/steerd}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
${CC:-cc} -Wall -Wextra -fPIC -shared tests/output-sync.c -o "$tmp/sync.so"
printf '192.0.2.1\n' > "$tmp/in"
failed=0
expect() {
    what=$1 want=$2 mode=$3
    shift 3
    rc=0
    LD_PRELOAD="$tmp/sync.so" STEER_TEST_SYNC="$mode" "$BIN" "$@" >"$tmp/out" 2>"$tmp/err" || rc=$?
    if [ "$rc" != "$want" ]; then
        echo "FAIL $what — код $rc вместо $want"
        failed=$((failed+1))
    fi
}
expect "fit после сигнала" 0 signal fit "$tmp/in" --budget 1 --report "$tmp/report"
expect "srs после сигнала" 0 signal srs-read tests/srs/youtube.srs --out "$tmp/dom"
expect "ошибка каталога после замены" 1 dir srs-read tests/srs/youtube.srs --out "$tmp/dom2"
grep -Fq "steer: srs: не сохранить изменения каталога $tmp/" "$tmp/err" || exit 1
[ -s "$tmp/dom2" ] && [ -z "$(find "$tmp" -name '.steer-srs.*')" ] || exit 1
echo "output-sync: $((3-failed)) passed, $failed failed"
[ "$failed" = 0 ]
