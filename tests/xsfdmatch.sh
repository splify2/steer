#!/bin/sh
# Линкуем сам обработчик выхода, заменяем только границу с ОС.
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
obj=$host/obj/plug-xsteer
cc -Wall -Wextra -Werror -Wl,--gc-sections -Wl,--wrap=socket,--wrap=connect,--wrap=getsockopt,--wrap=send,--wrap=write,--wrap=time,--wrap=xs_hs_hybrid \
    $(make -s print-inc) tests/xsfdmatch.c tests/xsmemory-io.c "$obj"/src_proto_*.o \
    "$obj"/src_plugkit_plugkit.c.o "$obj"/src_plugkit_pkjson.c.o "$obj"/src_lib_ctlcall.c.o "$obj"/src_lib_log.c.o \
    "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -o "$host/xsfdmatch"
cc -Wall -Wextra -Werror -Isrc/proto/xsteer tests/xsqosmatch.c src/proto/xsteer/xsqos.c -lpthread -o "$host/xsqosmatch"
"$host/xsqosmatch"
router=$(mktemp -d)
trap 'rm -rf "$router"' EXIT
mkdir -p "$router/plugins/xsteer/bin"
cp -r plugins/xsteer/kinds "$router/plugins/xsteer/"
cp -r plugins/net1 "$router/plugins/"
sed "s/@VERSION@/$(cat VERSION)/g" plugins/xsteer/plugin.json > "$router/plugins/xsteer/plugin.json"
cc -Wall -Wextra -Werror -ffunction-sections -Wl,--gc-sections $(make -s print-inc) \
    -Wl,--wrap=bind,--wrap=listen,--wrap=accept4,--wrap=bind_device,--wrap=dnsd_main,--wrap=loop_timer_set,--export-dynamic-symbol=send,--wrap=getsockopt \
    tests/xsrouter.c "$host"/obj/steerd/*.o "$host/obj/modcmd.o" \
    "$host/libsteer.so.$(cat VERSION)" "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -ldl -lm -o "$router/steerd"
cc -Wall -Wextra -Werror -ffunction-sections -Wl,--gc-sections $(make -s print-inc) \
    -Wl,--wrap=s2p_tun_open,--wrap=s2p_run_quiet,--wrap=socket,--wrap=connect,--wrap=xp_dial,--export-dynamic-symbol=send,--wrap=getsockopt \
    tests/xsrouter.c "$obj"/*.o "$host/plugins/net1/lib/libs2p-net.so.1" \
    -lpthread -o "$router/plugins/xsteer/bin/xsteer"
export XS_ROUTER="$router"
testfile=$PWD/tests/xsprofile.go
cd "${XSTEER_GO:-../xsteer-go}"
go test -count=1 -run '^(TestXlosslessVectors|TestReceiveProbe|TestScalePlateau|TestFlowQueues|TestShare|TestBrutalGuard|TestReadRateReport|TestDelivery|TestReportClasses|TestPathSelection|TestClassifier|TestLossModel|TestEntryOrder|TestEntryRankBounds|TestCatalogTransport|TestUpdatePinnedRoot|TestStreamRecord|TestReorderDeadline|TestOrderWrap|TestReorder|TestUpgradeStream|TestStreamBorrowedRecord|TestStreamFatalWrite|TestDatagramWindow)$' ./wire ./noise ./internal/qos ./client ./service ./xlink ./hub
go run "$testfile" "$(dirname "$testfile")/xsfdchain.go" "$(dirname "$testfile")/xsrouter.go" \
    "$host/plugins/xsteer/bin/xsteer" "$host/xsfdmatch" "$host/../xsmemory"
