#!/bin/sh
# Same private mount/PID/net namespaces and unprivileged runtime as direct_tcp_budget_test.sh.
set -eu
if [ "$#" -lt 2 ]; then
    echo "usage: $0 BASELINE_FULL CANDIDATE_FULL [--n 100 1000] [--repeat R] [--exchanges K]" >&2
    exit 2
fi
baseline=$(realpath "$1")
candidate=$(realpath "$2")
shift 2
exec unshare -mpnf --mount-proc --propagation private sh -ec '
    mount -t tmpfs tmpfs /run
    cp "$1" /run/baseline
    cp "$2" /run/candidate
    for name in direct_tcp_sparse_test direct_tcp_budget_test prototype_test prototype_socks_outbound_test socks_loopback_test vless_loopback_test; do
        cp "$3/$name.py" /run/
    done
    shift 3
    cd /run
    for d in /etc /tmp /var; do mount -t tmpfs tmpfs "$d"; done
    chmod 1777 /tmp
    ip link set lo up
    exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs \
        prlimit --nofile=4096:4096 env -i PATH=/usr/bin:/bin HOME=/tmp \
        python3 -Bu direct_tcp_sparse_test.py /run/baseline /run/candidate "$@"
' sh "$baseline" "$candidate" "$(realpath "$(dirname "$0")")" "$@"
