#!/bin/sh
# Private netns; only UDP is delayed. Paths passed to Python may be absolute.
# Usage: named_hy2_rx32_netns.sh --core /path/to/Full --hysteria-cli /path/to/hysteria --case long
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
export GOMAXPROCS=2
cpus=$(python3 -c 'import os; print(",".join(map(str, sorted(os.sched_getaffinity(0))[:2])))')
exec timeout -k 2 85 taskset -c "$cpus" unshare -nmpf --kill-child --mount-proc --propagation private sh -ec '
 ip link set lo up
 # Bound local TCP autotuning (this private network namespace only), not HY2 memory.
 sysctl -qw "net.ipv4.tcp_rmem=4096 65536 131072" "net.ipv4.tcp_wmem=4096 65536 131072"
 sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem >&2
 # Only the HY2 UDP leg; both directions share the isolated loopback qdisc.
 tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
 tc qdisc add dev lo parent 1:3 handle 30: netem delay 4ms limit 16384
 tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff flowid 1:3
 tc filter show dev lo parent 1: >&2
 trap "tc -s qdisc show dev lo >&2" EXIT
 python3 -B "$@"
' sh "$here/named_hy2_rx32_test.py" "$@"
