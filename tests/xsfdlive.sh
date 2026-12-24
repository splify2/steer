#!/bin/sh
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
obj=$host/obj/plug-xsteer
export STEER_XNODE_PACKET="$host/xsfdlive"
export STEER_XNODE_TEST="$host/plugins/xsteer/bin/xsteer"
main=tests/xsfdlive.c
trace=
if [ "${1:-}" = perf ] || [ "${1:-}" = perf-build ]; then
    main=tests/xsperf.c
    trace=-Wl,--wrap=s2p_qc_stats_get
    export STEER_XNODE_PACKET="$host/xsperf"
fi
cc -O2 $trace -DXS_PERF_STATS -Wall -Wextra -Werror -Wl,--gc-sections $(make -s print-inc) "$main" "$obj"/src_proto_*.o \
    "$obj"/src_plugkit_plugkit.c.o "$obj"/src_plugkit_pkjson.c.o "$obj"/src_lib_ctlcall.c.o "$obj"/src_lib_log.c.o \
    "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -o "$STEER_XNODE_PACKET"
root=$(realpath "${XSTEER_GO:-../xsteer-go}")
if [ "${1:-}" = perf ] || [ "${1:-}" = perf-build ]; then
    overlay=$host/xsperf-overlay.json
    python3 -c 'import json,sys; print(json.dumps({"Replace":{sys.argv[1]:sys.argv[2]}}))' \
        "$root/hub/steer_perf_test.go" "$PWD/tests/xsperf.go.in" >"$overlay"
    cd "$root"
    if [ "$1" = perf-build ]; then
        go test -overlay "$overlay" -run '^$' ./hub
        exit
    fi
    XS_PERF="$STEER_XNODE_PACKET" go test -overlay "$overlay" -count=1 -v -run "${XS_PERF_RUN:-^TestSteerPerf$}" ./hub
    exit
fi
overlay=$host/xsfd-overlay.json
python3 -c 'import json,sys; print(json.dumps({"Replace":{sys.argv[1]:sys.argv[2]}}))' \
    "$root/node/steer_fd_test.go" "$PWD/tests/xsfdnode.go.in" >"$overlay"
cd "$root"
if [ "${1:-}" = build ]; then
    go test -overlay "$overlay" -run '^$' ./node
    exit
fi
go test -overlay "$overlay" -race -v -count=1 -run '^(TestSteerFD|TestNode|TestRenewalAndRotation)$' ./node
