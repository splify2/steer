#!/bin/sh
# OLD_LIBS and OLD_SOURCE belong to the same frozen net1 1.6.3 checkout.
set -eu
cd "$(dirname "$0")/.."
. build/sources.sh
OLD="$(realpath "${OLD_LIBS:?set OLD_LIBS to a frozen 1.6.3 distribution}")"
NEW="$(realpath "${NEW_LIBS:?set NEW_LIBS to the candidate distribution}")"
SRC="$(realpath "${OLD_SOURCE:?set OLD_SOURCE to the frozen source tree}")"
old_path="$OLD/plugins/net1/lib:$OLD"
new_path="$NEW/plugins/net1/lib:$NEW"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
for name in $(profile_var PLUGINS_NET1); do
    binary="$OLD/plugins/$name/bin/$name"
    [ -x "$binary" ] || { echo "missing baseline program: $name"; exit 1; }
    sha256sum "$binary" > "$work/before"
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$old_path" "$binary" > "$work/old" 2>&1
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$new_path" "$binary" > "$work/new" 2>&1
    sha256sum "$binary" > "$work/after"
    cmp "$work/before" "$work/after"
    grep -q '^steer: net1 1\.6\.3 (ABI 1\.5, отпечаток 3eaa55ce2b68a813) подходит$' "$work/old"
    grep -q '^steer: net1 1\.7\.0 (ABI 1\.6, отпечаток 3eaa55ce2b68a813) подходит$' "$work/new"
    echo "PASS frozen $name: old and candidate provider, unchanged binary"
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
for path in "$old_path" "$new_path"; do
    env -u STEER_LIB_PROBE -u STEER_EVENT_FD -u STEER_SUPD -u STEER_TUN_TCPPORT -u STEER_PLATFORM \
        PATH="$work:$PATH" LD_BIND_NOW=1 LD_LIBRARY_PATH="$path" STEER_TUN_NOGSO=1 STEER_TUN_SPARES=0 \
        STEER_TUN_THREADS=1 "$work/legacy"
done
sha256sum "$work/legacy" > "$work/after"
cmp "$work/before" "$work/after"

for name in $(profile_var PLUGINS_NET1); do
    binary="$NEW/plugins/$name/bin/$name"
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$new_path" "$binary" > "$work/new" 2>&1
    rc=0
    LD_BIND_NOW=1 STEER_LIB_PROBE=1 LD_LIBRARY_PATH="$old_path" "$binary" > "$work/reject" 2>&1 || rc=$?
    if [ "$rc" != 2 ] || ! grep -Eq '^steer: библиотека net1 1\.6\.3 \(ABI 1\.5\), а плагин собран для ABI 1\.6 — обновите net1$' "$work/reject"; then
        echo "candidate $name: expected ABI minor refusal, rc=$rc" >&2
        cat "$work/reject" >&2; exit 1
    fi
    printf 'PASS candidate %s: rc=%s, %s\n' "$name" "$rc" "$(cat "$work/reject")"
done
nm -D -u "$NEW/plugins/vless/bin/vless" | grep -Eq '[[:space:]]w s2p_pool_run_with_extensions(@|$)'
nm -D -u "$NEW/plugins/hysteria2/bin/hysteria2" | grep -q 's2p_stack_run_ex@'
echo 'PASS new VLESS watch entry and existing HY2 flow entry'
