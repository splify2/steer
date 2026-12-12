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
case "${PARTIAL:-} $*" in "1 netns add obfs-s"*) exit 0 ;; esac
exit 1
STUB
chmod +x "$d/id" "$d/ip"
ln -s ip "$d/pkill"

fails=0
for stand in run-xsteer run-xsteer-stream probe run-obfs; do
    : >"$LOG"
    rc=0
    case "$stand" in
        run-obfs)
            # Первый add отклонён. Убирать нечего даже при совпадении имён.
            UID_TEST=0 STEER=/bin/true OBFS_SERVER=/bin/true sh tests/run-obfs.sh >/dev/null || rc=$?
            want=0
            grep -q '^ip netns add ' "$LOG" || exit 1 ;;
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
# Второй add отклонён. Убирается только первое пространство.
: >"$LOG"
rc=0
PARTIAL=1 UID_TEST=0 STEER=/bin/true OBFS_SERVER=/bin/true sh tests/run-obfs.sh >/dev/null || rc=$?
[ "$rc" -eq 2 ]
first=$(awk 'NR == 1 {print $4}' "$LOG")
grep -Fxq "ip netns delete $first" "$LOG"
if grep -E '^ip netns (exec|delete) obfs-c' "$LOG"; then exit 1; fi
[ "$fails" -eq 0 ] || exit 1
echo "proto-netns: четыре стенда не затрагивают чужие пространства"
