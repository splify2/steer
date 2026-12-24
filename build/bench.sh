#!/bin/sh
# Собрать под цель замер шифров (tests/xsbench.c, tests/crypt/crbench.c) и векторы слоя (tests/scryptomatch.c) —
# тем же zig и с теми же ключами, что сборка поставки. Запускается в образе сборки:
#
#     docker run --rm -v "$PWD:/src" -w /src --entrypoint sh steer-builder:<версия> \
#         /src/build/bench.sh aarch64-linux-musl cortex_a53 /src/build/bench
#
# Получится <выход>-xsbench, <выход>-crbench и <выход>-scryptomatch — статические бинарники, которые копируются
# на роутер (или гоняются под qemu-user) как есть. Векторы едут вместе с замером нарочно: скорость пути,
# который на этом процессоре считает неверно, ничего не стоит, а проверить ответ можно только на том же
# железе, где мерили. Ускорение выбирается при запуске; SC_BENCH_SOFT=1 у crbench — без расширений процессора.
set -eu
TARGET="${1:-aarch64-linux-musl}"
MCPU="${2:-cortex_a53}"
OUT="${3:-build/bench}"
cd "$(dirname "$0")/.."
. build/sources.sh
INC="$(for d in $(profile_var INC_DIRS); do printf -- '-I%s ' "$d"; done)"
CRYPTO="$(profile_var CRYPTO_SRC)"

one() {  # ИМЯ ФАЙЛЫ…
    name="$1"; shift
    # shellcheck disable=SC2086
    zig cc -target "$TARGET" ${MCPU:+-mcpu=$MCPU} -static -O2 -s -Wl,--gc-sections $INC -Itests \
        -o "$OUT-$name" "$@" $CRYPTO
}
one xsbench tests/xsbench.c src/proto/xsteer/xswire.c src/proto/tls/reality.c src/proto/tls/certverify.c \
    src/lib/evline.c src/lib/jsonw.c
one crbench tests/crypt/crbench.c
one scryptomatch tests/scryptomatch.c
ls -la "$OUT"-*
