#!/bin/sh
# Криптография движка (CRYPTO_SRC в build/sources.mk: src/lib/scrypto.c и src/crypt) одним архивом — для
# стендов, которые компонуют её отдельно от остального списка:
#
#     sh build/crypt.sh ВЫХОД.a [КЛЮЧИ КОМПИЛЯТОРА…]
#
# CC и AR — из окружения (zig: «zig cc …» и «zig ar»). Каталоги -I сценарий добавляет сам. Архив ставится в
# конец команды компоновки: из него берётся то, что позвали.
set -eu
OUT="${1:?нужен выходной архив}"; shift
CC="${CC:-cc}"
case "$CC" in zig*) AR="${AR:-zig ar}" ;; *) AR="${AR:-ar}" ;; esac
. build/sources.sh
SRC="$(profile_var CRYPTO_SRC)"
D="$OUT.d"
rm -rf "$D" "$OUT"
mkdir -p "$D"
export CC D
printf '%s\n' $SRC | xargs -P "$(nproc 2>/dev/null || echo 4)" -I{} sh -c '
    f="$1"; shift
    $CC "$@" -Isrc/lib -Isrc/crypt -c "$f" -o "$D/$(basename "$f" .c).o"' _ {} "$@"
$AR rcs "$OUT" "$D"/*.o
rm -rf "$D"
