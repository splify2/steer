#!/bin/sh
# Private namespaces only; the worker refuses to act on inherited host namespaces.
set -eu
if [ "$#" -lt 3 ] || [ "$#" -gt 5 ]; then echo "Usage: $0 awg|masque drop|direct HOST_PACKAGE [plain|offload] [base|points|rotation|repair]" >&2; exit 2; fi
case "$1:$2" in awg:drop|awg:direct|masque:drop|masque:direct) ;; *) exit 2 ;; esac
case "${4:-plain}" in plain|offload) ;; *) exit 2 ;; esac
case "${5:-base}" in base|points|rotation|repair) ;; *) exit 2 ;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
exec env -i PATH="$PATH" HOME=/run TMPDIR=/tmp LC_ALL=C.UTF-8 \
  unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private \
  python3 -Bu "$root/tests/warp-owner-netns.py" "$1" "$2" "$(realpath -e "$3")" "$root" "${4:-plain}" "${5:-base}" \
  "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/pid)"
