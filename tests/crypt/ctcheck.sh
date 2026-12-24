#!/bin/sh
# Прогнать ctcheck под valgrind: каждым компилятором, что есть, и обоими путями (с расширениями и без).
# Компилятор здесь — часть предмета проверки: «постоянное время» исходника он вправе превратить в переход.
#
#     VG=valgrind ZIG=zig sh tests/crypt/ctcheck.sh
set -u
cd "$(dirname "$0")/../.." || exit 2
VG="${VG:-valgrind}"; ZIG="${ZIG:-zig}"; CC="${CC:-cc}"; OUT="${BUILD:-build}/ctcheck.d"
command -v "$VG" >/dev/null 2>&1 || { echo "ctcheck: нет valgrind — пропускаю"; exit 0; }
mkdir -p "$OUT"; rc=0
# Запуск самой glibc в статическом бинарнике (разбор LD_LIBRARY_PATH) — не наш код.
printf '{\n glibc-start\n Memcheck:Cond\n ...\n fun:_dl_non_dynamic_init\n}\n' >"$OUT/supp"
SRCS="tests/crypt/ctcheck.c $(ls src/crypt/*.c)"
one() {  # ИМЯ КОМАНДА…
	name=$1; shift
	# -static: valgrind иначе требует отладочных символов ld.so.
	# shellcheck disable=SC2086
	"$@" -g -static -DCR_CTCHECK -o "$OUT/$name" $SRCS 2>"$OUT/$name.log" || { echo "$name: НЕ СОБРАЛОСЬ"; cat "$OUT/$name.log"; rc=1; return; }
	if env -i VALGRIND_LIB="${VALGRIND_LIB:-}" "$VG" -q --suppressions="$OUT/supp" --error-exitcode=9 "$OUT/$name" leak >"$OUT/$name.log" 2>&1; then
		echo "$name: СТЕНД СЛЕП — намеренная утечка не замечена"; rc=1; return
	fi
	for way in hw soft; do
		if env -i VALGRIND_LIB="${VALGRIND_LIB:-}" "$VG" -q --suppressions="$OUT/supp" --error-exitcode=9 "$OUT/$name" $way >"$OUT/$name.log" 2>&1; then
			echo "$name $way: переходов и адресов по секрету нет"
		else
			echo "$name $way: УТЕЧКА ИЛИ ОТКАЗ"; head -40 "$OUT/$name.log"; rc=1
		fi
	done
}
[ -n "${VALGRIND_LIB:-}" ] || unset VALGRIND_LIB
for o in -O1 -O2 -O3 -Os; do one "cc$o" "$CC" $o; done
if command -v "$ZIG" >/dev/null 2>&1; then
	for o in -O2 -O3 -Oz; do one "clang$o" "$ZIG" cc -target x86_64-linux-musl -mcpu=baseline $o; done
	one clang-i686 "$ZIG" cc -target x86-linux-musl -mcpu=pentium4 -O2
fi
exit $rc
