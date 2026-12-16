#!/bin/sh
# Read-only checks on a prepared OpenWrt target. Also exercised in the guest.
set -eu
set -o pipefail
export LC_ALL=C
stage=system
trap 'echo "FAIL OpenWrt $stage" >&2' EXIT
. /etc/openwrt_release
echo "OpenWrt $DISTRIB_RELEASE $DISTRIB_TARGET $(uname -r)"
opkg print-architecture
opkg list-installed | awk '$1 ~ /^(steer|splify2)(-|$)/ { print $1,$3; seen=1 } END { exit !seen }'
awk '/^(MemTotal|MemAvailable):/ { print }' /proc/meminfo
if [ -d /overlay ]; then df -k /overlay; else df -k /; fi

stage=spec
spec=
for path in /etc/steer/spec.json /etc/steer/spec.yaml; do
    [ ! -L "$path" ]
    if [ -e "$path" ]; then
        [ -z "$spec" ] && [ -f "$path" ] || exit 1
        spec=$path
    fi
done
[ -n "$spec" ]
[ "$(ls -ln "$spec" | awk '{print $1,$3,$4}')" = "-rw------- 0 0" ]
echo "spec $(basename "$spec")"
steer spec convert --json --spec "$spec" 2>/dev/null | sha256sum

stage=rpcd
# SHA-256 of sorted method names (one per line) from rpcd-1.3.json.
methods=$(ubus -v list splify2 | awk -F '"' '/^[[:space:]]*"/ {print $2}' | sort | sha256sum)
[ "${methods%% *}" = 47b572f2ec53f6a218aec7cf709d6aa606c088c152790e3252fd24a611d97046 ]
stage=procd
service=$(ubus call service list '{"name":"steer"}')
previous=
for name in core ui; do
    pid=$(jsonfilter -s "$service" -e "@.steer.instances.$name.pid")
    [ "$pid" -gt 1 ] && [ "$pid" != "$previous" ] || exit 1
    previous=$pid
    echo "$name pid $pid"
    awk '/^(VmRSS|VmHWM):/ {print; n++} END {exit n!=2}' "/proc/$pid/status"
    if [ -r "/proc/$pid/smaps_rollup" ]; then
        awk '/^Pss:/ {print}' "/proc/$pid/smaps_rollup"
    fi
done
trap - EXIT
echo 'PASS OpenWrt spec, 98 rpcd names, procd core and ui'
