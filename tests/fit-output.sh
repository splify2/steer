#!/bin/sh
# Публичный контракт вывода fit; только временные файлы и локальные устройства.
set -eu
BIN="${STEER:-./build/steer}"
T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT
printf '%s\n' 192.0.2.1 192.0.2.3 > "$T/input"
printf '%s\n' 192.0.2.200 > "$T/exclude"

run_fit() { "$BIN" fit "$T/input" --budget 1 --exclude "$T/exclude" "$@"; }
fail() { printf 'fit-output: %s\n' "$*" >&2; exit 1; }

touch "$T/punch"
chmod 0640 "$T/punch"
run_fit --punch-out "$T/punch" --report "$T/report" > "$T/out"
[ "$(cat "$T/out")" = 192.0.2.0/24 ] || fail "неверный fitted"
cmp "$T/punch" "$T/exclude"
[ "$(stat -c %a "$T/punch")" = 640 ] || fail "изменился режим прежнего файла"
grep -q '"fits":true,"punched":1' "$T/report" || fail "неверный JSON"

# Настоящий короткий вывод (EFBIG) не должен обрезать прежний файл даже через ссылку.
python3 - "$BIN" "$T" <<'PY'
import os, pathlib, resource, signal, subprocess, sys
root = pathlib.Path(sys.argv[2])
def limit():
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    resource.setrlimit(resource.RLIMIT_FSIZE, (3, 3))
for option in ("--report", "--punch-out"):
    target = root / option
    target.write_bytes(b"previous")
    link = root / (option + ".link")
    link.symlink_to(target.name)
    r = subprocess.run([sys.argv[1], "fit", root/"input", "--exclude", root/"exclude",
                        "--budget", "1", option, link],
                       capture_output=True, preexec_fn=limit)
    assert r.returncode == 2 and bytes(link) in r.stderr, r
    assert link.is_symlink() and target.read_bytes() == b"previous", option
    assert option != "--punch-out" or not r.stdout, r
    assert not list(root.glob(".steer-fit.*"))

# Открываем оба конца, чтобы тест не повис, даже если fit заменит FIFO.
pipe = root / "pipe"
os.mkfifo(pipe)
fd = os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
try:
    r = subprocess.run([sys.argv[1], "fit", root/"input", "--exclude", root/"exclude",
                        "--budget", "1", "--punch-out", pipe, "--report", root/"report"],
                       capture_output=True, timeout=5)
    assert r.returncode == 0 and b"steer[warn] fit:" in r.stderr and pipe.is_fifo(), r
    assert os.read(fd, 100) == (root/"exclude").read_bytes()
finally:
    os.close(fd)
PY

mkdir "$T/dir"
ln -s ../punch "$T/dir/next"
ln -s "$T/dir/next" "$T/link"
ln -s dir/new "$T/dangling"
ln "$T/punch" "$T/other"
echo old > "$T/other"
(umask 027; run_fit --punch-out "$T/link" --report "$T/dangling" > "$T/out" 2>"$T/err")
[ ! -s "$T/err" ] && [ -L "$T/link" ] && [ -L "$T/dir/next" ] && [ -L "$T/dangling" ] || fail "символические ссылки"
cmp "$T/punch" "$T/exclude"
[ "$(cat "$T/other")" = old ] || fail "изменена другая жёсткая ссылка"
[ "$(stat -c %a "$T/dir/new")" = 640 ] && cmp "$T/report" "$T/dir/new" || fail "новый файл через ссылку"

rc=0
run_fit --report "$T/dir" > "$T/out" 2>"$T/err" || rc=$?
[ "$rc" = 2 ] && [ -d "$T/dir" ] && grep -Fq 'steer[warn] fit:' "$T/err" || fail "каталог"

if [ -c /dev/full ]; then
    rc=0
    run_fit --punch-out /dev/full --report "$T/no-report" > "$T/out" 2>"$T/err" || rc=$?
    [ "$rc" -eq 2 ] || fail "сбой записи punch: код $rc вместо 2"
    [ ! -s "$T/out" ] || fail "опубликован fitted без punch"
    [ ! -e "$T/no-report" ] || fail "опубликован отчёт без punch"
    grep -q '/dev/full' "$T/err" || fail "не назван путь punch"
    grep -Fq 'steer[warn] fit:' "$T/err" || fail "нет предупреждения о прямой записи"

    rc=0
    run_fit --punch-out "$T/punch" --report "$T/no-report" > /dev/full 2>"$T/err" || rc=$?
    [ "$rc" -eq 2 ] || fail "сбой stdout: код $rc вместо 2"
    [ ! -e "$T/no-report" ] || fail "опубликован отчёт при сбое stdout"
    grep -q 'stdout' "$T/err" || fail "не назван stdout"

    rc=0
    run_fit --punch-out "$T/punch" --report /dev/full > "$T/out" 2>"$T/err" || rc=$?
    [ "$rc" -eq 2 ] || fail "сбой отчёта: код $rc вместо 2"
    grep -q '/dev/full' "$T/err" || fail "не назван путь отчёта"
fi

rc=0
run_fit --punch-out "$T/no-dir/x" > "$T/out" 2>"$T/err" || rc=$?
[ "$rc" -eq 2 ] || fail "сбой открытия punch: код $rc вместо 2"
[ ! -s "$T/out" ] || fail "опубликован fitted после отказа открытия punch"

rc=0
"$BIN" fit "$T/input" --budget 1 --levels 32 --report "$T/report" > "$T/out" || rc=$?
[ "$rc" -eq 1 ] || fail "недостаточный бюджет: код $rc вместо 1"
cmp "$T/input" "$T/out"
grep -q '"fits":false,"punched":0' "$T/report" || fail "неверный отчёт о бюджете"
echo "fit-output: все проверки прошли"
