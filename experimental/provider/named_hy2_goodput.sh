#!/bin/sh
# Usage: named_hy2_goodput.sh ONE_WAY_UDP_MS --core FULL --hysteria-cli HYSTERIA [...]
set -eu
case ${1-} in 0|1|2|4|8|16) ;; *) echo 'expected one-way UDP delay (0/1/2/4/8/16 ms)' >&2; exit 2 ;; esac
delay=$1; shift
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private sh -ec '
    ip link set lo up
    if [ "$1" != 0 ]; then
        tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        tc qdisc add dev lo parent 1:3 handle 30: netem delay "${1}ms"
        tc filter add dev lo parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff flowid 1:3
    fi
    trap "tc -s qdisc show dev lo >&2" EXIT
    delay=$1; shift; python3 -B "$@" --udp-delay-ms "$delay"
' sh "$delay" "$here/named_hy2_goodput.py" "$@"
