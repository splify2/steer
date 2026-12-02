#!/bin/sh
# Pin the entire fixture (including namespaces and their children), not make.
set -eu
command -v taskset >/dev/null 2>&1 || {
    echo "fixture-cpus: нужен taskset (util-linux) для ограничения стенда двумя CPU" >&2
    exit 2
}
cpus=$(python3 -c 'import os; print(",".join(map(str, sorted(os.sched_getaffinity(0))[:2])))')
[ -n "$cpus" ] || { echo "fixture-cpus: нет доступных CPU" >&2; exit 2; }
exec taskset -c "$cpus" "$@"
