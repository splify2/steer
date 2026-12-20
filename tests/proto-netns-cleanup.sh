#!/bin/sh
# До создания своих пространств стенд не должен трогать чужие процессы.
# Подменяем системные команды, чтобы и ошибочный сценарий был безопасен.
set -eu
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
export PATH="$d:$PATH" LOG="$d/calls"
cat > "$d/id" <<'STUB'
#!/bin/sh
echo "${UID_TEST:-65534}"
STUB
cat > "$d/ip" <<'STUB'
#!/bin/sh
echo "${0##*/} $*" >>"$LOG"
exit 1
STUB
chmod +x "$d/id" "$d/ip"
ln -s ip "$d/pkill"

fails=0
for stand in run-xsteer run-xsteer-stream probe; do
    : >"$LOG"
    rc=0
    case "$stand" in
        *)
            want=2
            [ "$stand" != probe ] || want=0
            UID_TEST=65534 sh "tests/$stand.sh" >/dev/null || rc=$? ;;
    esac
    if [ "$rc" != "$want" ] || grep -qv '^ip netns add ' "$LOG"; then
        echo "$stand: код $rc, ожидался $want, вызовы до создания пространства" >&2
        cat "$LOG" >&2
        fails=$((fails + 1))
    fi
done
[ "$fails" -eq 0 ] || exit 1
echo "proto-netns: три стенда не затрагивают чужие пространства"
