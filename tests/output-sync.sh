#!/bin/sh
# Только нативная динамическая сборка стенда. fit и srs-read исполняет steerd.
set -eu
BIN="${STEERD:-./build/steerd}"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
${CC:-cc} -Wall -Wextra -fPIC -shared tests/output-sync.c -o "$tmp/sync.so" -ldl
printf '192.0.2.1\n' > "$tmp/in"
failed=0 total=0
expect() {
    total=$((total+1))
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
mkdir "$tmp/target"
ln -s target/saved "$tmp/link"
for option in --report --punch-out; do
    for mode in file rename; do
        printf 'прежний файл\n' > "$tmp/target/saved"
        expect "fit $option при отказе $mode" 2 "$mode" fit "$tmp/in" "$option" "$tmp/link"
        total=$((total+1))
        if [ ! -L "$tmp/link" ] || [ "$(cat "$tmp/target/saved")" != "прежний файл" ] ||
           [ -n "$(find "$tmp" -name '.steer-fit.*')" ] || ! grep -Fq "$tmp/link" "$tmp/err" ||
           { [ "$option" = --punch-out ] && [ -s "$tmp/out" ]; }; then
            echo "FAIL fit $option — отказ $mode не сохранил файлы или порядок вывода"
            failed=$((failed+1))
        fi
    done
done
expect "fit без права создавать файлы" 0 denied fit "$tmp/in" --report "$tmp/link"
grep -Fq "steer[warn] fit:" "$tmp/err" && grep -q '"fits":true' "$tmp/target/saved" || exit 1
expect "fit при отказе синхронизации каталога" 2 dir fit "$tmp/in" --report "$tmp/link"
grep -Fq "не сохранить изменения каталога $tmp/target/" "$tmp/err" || exit 1
expect "srs после сигнала" 0 signal srs-read tests/srs/youtube.srs --out "$tmp/dom"
expect "ошибка каталога после замены" 1 dir srs-read tests/srs/youtube.srs --out "$tmp/dom2"
grep -Fq "steer: srs: не сохранить изменения каталога $tmp/" "$tmp/err" || exit 1
[ -s "$tmp/dom2" ] && [ -z "$(find "$tmp" -name '.steer-srs.*')" ] || exit 1
echo "output-sync: $((total-failed)) passed, $failed failed"
[ "$failed" = 0 ]
