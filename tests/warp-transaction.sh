#!/bin/sh
# Test-only wrappers; no provider URLs, TUN or host route. Never run the live helper as a fallback.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd); PKG=$(realpath -e "$1"); T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
export LD_LIBRARY_PATH="$PKG:$PKG/plugins/net1/lib"
set --; for d in "$ROOT"/src/*; do [ ! -d "$d" ] || set -- "$@" -I"$d"; done
for f in "$PKG"/obj/plug-warpbox/*.o; do case "$f" in *main_warpbox.c.o|*wbmain.c.o|*pkmain.c.o) ;; *) set -- "$@" "$f";; esac; done
cd "$T"; cc -include "$PKG/obj/s2p-names.h" -O1 -ffunction-sections -fdata-sections -Wl,--gc-sections -I"$ROOT/src/proto/warp" "$ROOT/tests/warp-transaction.c" "$@" "$PKG"/plugins/net1/lib/libs2p-net.so.1 "$PKG"/libsteer*.so.* -lpthread -lm -Wl,--wrap=clock_gettime,--wrap=awg_scan_down,--wrap=wb_gate,--wrap=wb_gate_info,--wrap=wb_ping_dev,--wrap=awg_scan_stat,--wrap=wb_trace_dev,--wrap=wb_trace_live,--wrap=if_nametoindex,--wrap=wb_provision_until,--wrap=s2p_wb_https,--wrap=s2p_plat,--wrap=wb_clock_read,--wrap=wb_mq_reconfigure,--wrap=wb_mq_stats -o txn
./txn
