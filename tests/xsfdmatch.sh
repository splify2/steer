#!/bin/sh
# Линкуем сам обработчик выхода, заменяем только границу с ОС.
set -eu
host=$(realpath "${BUILD:-build}/libs-host")
export LD_LIBRARY_PATH="$host:$host/plugins/net1/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
obj=$host/obj/plug-xsteer
cc -Wall -Wextra -Werror -Wl,--gc-sections -Wl,--wrap=socket,--wrap=connect,--wrap=getsockopt,--wrap=send,--wrap=write,--wrap=time,--wrap=xs_hs_hybrid \
    $(make -s print-inc) tests/xsfdmatch.c tests/xsmemory-io.c "$obj"/src_proto_*.o \
    "$obj"/src_plugkit_plugkit.c.o "$obj"/src_plugkit_pkjson.c.o "$obj"/src_lib_ctlcall.c.o \
    "$host/plugins/net1/lib/libs2p-net.so.1" -lpthread -o "$host/xsfdmatch"
cc -Wall -Wextra -Werror -Isrc/proto/xsteer tests/xsqosmatch.c src/proto/xsteer/xsqos.c -lpthread -o "$host/xsqosmatch"
"$host/xsqosmatch"
testfile=$PWD/tests/xsprofile.go
cd "${XSTEER_GO:-../xsteer-go}"
go test -count=1 -run '^(TestReceiveProbe|TestScalePlateau|TestFlowQueues|TestShare|TestBrutalGuard|TestReadRateReport|TestDelivery|TestReportClasses|TestPathSelection|TestClassifier|TestLossModel|TestEntryOrder|TestEntryRankBounds|TestCatalogTransport|TestUpdatePinnedRoot|TestStreamRecord|TestReorderDeadline|TestOrderWrap|TestReorder|TestUpgradeStream|TestStreamBorrowedRecord|TestStreamFatalWrite|TestDatagramWindow)$' ./wire ./noise ./internal/qos ./client ./service ./xlink ./hub
go run "$testfile" "$(dirname "$testfile")/xsfdchain.go" "$host/plugins/xsteer/bin/xsteer" "$host/xsfdmatch" "$host/../xsmemory"
