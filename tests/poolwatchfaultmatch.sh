#!/bin/sh
# Rootless, offline. Run: sh tests/poolwatchfaultmatch.sh
set -eu
cd "$(dirname "$0")/.."
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" tests/poolwatchfaultmatch.c src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c \
    $(profile_var PLATFORM_SRC) -Wl,--gc-sections,--wrap=pthread_create -pthread -ldl -o "$dir/check"

# stdout is the real evline pipe. Read through EOF, not a timed "no events yet".
python3 -B - "$dir" <<'PY'
import json, os, subprocess, sys
from pathlib import Path

d = Path(sys.argv[1])
env = dict(os.environ, STEER_EVENT_FD='1', STEER_SUPD='')
failed = False
for mode in ('unchecked', 'checked'):
    status = d / (mode + '.json')
    p = subprocess.run([d/'check', mode, status], env=env, stdout=subprocess.PIPE,
                       check=True, timeout=5)
    events = [json.loads(line) for line in p.stdout.splitlines()]
    health = [e for e in events if e['ev'] in ('pool-device', 'up', 'down')]
    checked = mode == 'checked'
    expected = [{'ev': 'up' if checked else 'pool-device', 'dev': 'tun0'}]
    s = json.loads(status.read_text())
    pending_ok = 'health_pending' not in s if checked else s.get('health_pending') is True
    if health != expected:
        print(f'FAIL {mode}: expected {expected}, received {health}', file=sys.stderr)
        failed = True
    elif (s['up'] is not checked or not pending_ok
          or [n['index'] for n in s['active']] != ([0] if checked else [])):
        print(f'FAIL {mode}: status={s}', file=sys.stderr)
        failed = True
    else:
        print(f'PASS {mode}: {health}; active={s["active"]}')
sys.exit(int(failed))
PY
