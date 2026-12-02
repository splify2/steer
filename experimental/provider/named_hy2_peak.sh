#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
exec timeout -k 3 90 unshare --net --pid --mount --fork --mount-proc --propagation private --kill-child sh -ec '
    ip link set lo up
    exec python3 -B "$@"
' sh "$here/named_hy2_peak.py" "$@"
