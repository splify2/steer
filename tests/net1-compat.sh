#!/bin/sh
# OLD_LIBS и OLD_SOURCE — одна и та же сборка до смены отпечатка (1.9.10 или 1.6.3).
set -eu
cd "$(dirname "$0")/.."
. build/sources.sh
OLD="$(realpath "${OLD_LIBS:?нужна раскладка net1 1.9.10 или 1.6.3}")"
NEW="$(realpath "${NEW_LIBS:?set NEW_LIBS to the candidate distribution}")"
SRC="$(realpath "${OLD_SOURCE:?set OLD_SOURCE to the frozen source tree}")"
old_path="$OLD/plugins/net1/lib:$OLD"
new_path="$NEW/plugins/net1/lib:$NEW"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
version="$(sed -n 's/^#define S2P_NET_VERSION "\(.*\)"$/\1/p' src/net1/s2pver.h)"
abi="$(awk -v v="$version" '$1 == v {print $2}' build/net1/abi.lst)"
fp="$(awk -v v="$version" '$1 == v {print $3}' build/net1/abi.lst)"
old_version="$(sed -n 's/^#define S2P_NET_VERSION "\(.*\)"$/\1/p' "$SRC/src/net1/s2pver.h" 2>/dev/null || sed -n 's/^#define S2P_NET_VERSION "\(.*\)"$/\1/p' "$SRC/src/net1/s2pnet.h")"
old_abi="$(awk -v v="$old_version" '$1 == v {print $2}' build/net1/abi.lst)"
# Старый помощник узнаёт новую библиотеку по отпечатку ещё до входа в main.
reject_new() {
    rc=0
    LD_BIND_NOW=1 LD_LIBRARY_PATH="$new_path" "$1" > "$work/reject" 2>&1 || rc=$?
    if [ "$rc" != 2 ] || ! grep -Fq "steer: библиотека net1 $version собрана с другой раскладкой структур, чем плагин (отпечаток $fp, у плагина 3eaa55ce2b68a813)" "$work/reject"; then
        cat "$work/reject" >&2; exit 1
    fi
}
for name in $(profile_var PLUGINS_NET1); do
    binary="$OLD/plugins/$name/bin/$name"
    [ -x "$binary" ] || { echo "missing baseline program: $name"; exit 1; }
    sha256sum "$binary" > "$work/before"
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$old_path" "$binary" > "$work/old" 2>&1
    STEER_LIB_PROBE=1 reject_new "$binary"
    sha256sum "$binary" > "$work/after"
    cmp "$work/before" "$work/after"
    grep -Fxq "steer: net1 $old_version (ABI $old_abi, отпечаток 3eaa55ce2b68a813) подходит" "$work/old"
    echo "PASS $name с net1 $old_version: прежняя библиотека подходит, новая отвергнута"
done

# Build once against the old header, old constructor and old SONAME. No real
# interface, netns or external endpoint: fake only the TUN and its setup.
fixture="$PWD/tests/abi/net1-pool-legacy.c"
(
    cd "$SRC"
    . build/sources.sh
    set --
    for dir in $(profile_var INC_DIRS); do set -- "$@" "-I$dir"; done
    "${CC:-cc}" -O2 -Wall -Wextra -Werror -UNDEBUG "$@" -Dpool_run=s2p_pool_run \
        "$fixture" src/net1/s2pcheck.c "$OLD/plugins/net1/lib/libs2p-net.so.1" \
        -Wl,-rpath-link,"$OLD" -ldl -o "$work/legacy"
)
nm -D -u "$work/legacy" | grep -q 's2p_pool_run@'
if nm -D -u "$work/legacy" | grep -Eq 's2p_pool_run_(ex|with_extensions)'; then
    echo 'legacy fixture unexpectedly imports a newer entrypoint' >&2; exit 1
fi
printf '#!/bin/sh\nexit 0\n' > "$work/ip"
chmod +x "$work/ip"
sha256sum "$work/legacy" > "$work/before"
env -u STEER_LIB_PROBE -u STEER_EVENT_FD -u STEER_SUPD -u STEER_TUN_TCPPORT -u STEER_PLATFORM \
    PATH="$work:$PATH" LD_BIND_NOW=1 LD_LIBRARY_PATH="$old_path" STEER_TUN_NOGSO=1 STEER_TUN_SPARES=0 \
    STEER_TUN_THREADS=1 "$work/legacy"
STEER_LIB_PROBE=0 reject_new "$work/legacy"
sha256sum "$work/legacy" > "$work/after"
cmp "$work/before" "$work/after"

for name in $(profile_var PLUGINS_NET1); do
    binary="$NEW/plugins/$name/bin/$name"
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$new_path" "$binary" > "$work/new" 2>&1
    grep -Fxq "steer: net1 $version (ABI $abi, отпечаток $fp) подходит" "$work/new"
    rc=0
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$old_path" "$binary" > "$work/reject" 2>&1 || rc=$?
    # У 1.6.3 ещё нет экспорта для warpbox. Загрузчик отказывает раньше конструктора.
    if [ "$old_version:$name:$rc" = 1.6.3:warpbox:127 ]; then
        grep -Fq 'undefined symbol: s2p_wb_https_tracked' "$work/reject"
    elif [ "$rc" != 2 ] || ! grep -Fxq "steer: библиотека net1 $old_version (ABI $old_abi), а плагин собран для ABI $abi — обновите net1" "$work/reject"; then
        echo "candidate $name: expected ABI minor refusal, rc=$rc" >&2
        cat "$work/reject" >&2; exit 1
    fi
    printf 'PASS candidate %s: rc=%s, %s\n' "$name" "$rc" "$(cat "$work/reject")"
done
# У ссылки на данные не должно быть своей копии в программе: net1 сравнивает
# SL_FULL по адресу и сама связана с -Bsymbolic.
nm -D -u "$NEW/plugins/vless/bin/vless" | grep -Eq '[[:space:]][vw] s2p_SL_FULL(@|$)'
nm -D -u "$NEW/plugins/warpbox/bin/warpbox" | grep -Eq '[[:space:]]w s2p_wb_json_string(@|$)'
nm -D -u "$NEW/plugins/vless/bin/vless" | grep -Eq '[[:space:]]w s2p_pool_run_with_extensions(@|$)'
nm -D -u "$NEW/plugins/hysteria2/bin/hysteria2" | grep -q 's2p_stack_run_ex@'
echo 'PASS new VLESS watch entry and existing HY2 flow entry'
