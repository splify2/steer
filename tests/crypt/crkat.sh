#!/bin/sh
# Прогнать crkat под каждую цель build/arches.sh: родные — как есть, чужие — под qemu-user.
#
#     ZIG=zig QEMU=/каталог/с/qemu-* sh tests/crypt/crkat.sh [цель…]
#
# Без zig делать нечего, без qemu для архитектуры — цель только собирается, и это сказано словами.
set -u
cd "$(dirname "$0")/../.." || exit 2
ZIG="${ZIG:-zig}"; QEMU="${QEMU:-}"; OUT="${BUILD:-build}/crkat"
command -v "$ZIG" >/dev/null 2>&1 || { echo "crkat: нет zig — кросс-сборку не проверить" >&2; exit 0; }
. build/arches.sh
mkdir -p "$OUT"; rc=0
# x86 на 32 битах в поставку не входит, но исполняется на машине сборки: это путь CR_64-нет без эмулятора.
for t in $ISAS "i686:x86-linux-musl:pentium4"; do
	name=${t%%:*}; rest=${t#*:}; triple=${rest%%:*}; mcpu=${rest#*:}
	[ $# -eq 0 ] || case " $* " in *" $name "*) ;; *) continue ;; esac
	bin="$OUT/$name"
	if ! "$ZIG" cc -target "$triple" -mcpu="$mcpu" -O2 -static -o "$bin" tests/crypt/crkat.c src/crypt/*.c; then
		echo "$name: НЕ СОБРАЛОСЬ"; rc=1; continue
	fi
	case "$triple" in
		x86*) run= ;;
		mipsel-*) run=qemu-mipsel ;; mips-*) run=qemu-mips ;; aarch64-*) run=qemu-aarch64 ;; arm-*) run=qemu-arm ;;
	esac
	if [ -n "$run" ]; then
		[ -n "$QEMU" ] && run="$QEMU/$run"
		command -v "$run" >/dev/null 2>&1 || { echo "$name: собралось, НЕ ЗАПУСКАЛОСЬ (нет $run)"; continue; }
	fi
	printf '%s: ' "$name"; $run "$bin" || rc=1
done
exit $rc
