#!/bin/sh
# Запуск из корня Steer после make xsteer2-build на Linux.
# XS_CPU задаёт одно разрешённое логическое ядро.
set -eu
build=$(realpath "${BUILD:-build}")
out=$build/libs-host/xsoptbench
mkdir -p "$out"
cpu=${XS_CPU:-0}
cc=${CC:-cc}
# shellcheck disable=SC2046
"$cc" -O2 -ffunction-sections -fdata-sections -Wl,--gc-sections $(make -s print-inc) \
    -o "$out/xsbench" tests/xsbench.c src/proto/xsteer/xswire.c \
    src/proto/tls/reality.c src/proto/tls/certverify.c \
    "$build/wolfssl-host/scrypto-cc.o" "$build/wolfssl-host/libwolfssl-cc.a" -lpthread -lm
"$cc" -O2 -Isrc/proto/xsteer tests/xsqosbench.c src/proto/xsteer/xsqos.c -lpthread -o "$out/qbench"
cd "${XSTEER_GO:-../xsteer-go}"
go test -c ./wire -o "$out/wire"
go test -c ./noise -o "$out/noise"
for i in 1 2 3 4 5; do
    taskset -c "$cpu" "$out/xsbench" 1200 0.18 1
    taskset -c "$cpu" "$out/qbench"
done
for p in wire noise; do
    GOMAXPROCS=1 taskset -c "$cpu" "$out/$p" -test.run '^$' \
        -test.bench 'Benchmark(ReadRecord|ServiceWrite|QueuedWrite)$' -test.benchtime 400ms -test.count 5
done
