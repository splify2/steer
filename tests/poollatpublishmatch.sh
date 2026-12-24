#!/bin/sh
# Offline deterministic paused-writer test. No slow disk or privileged TUN needed.
set -eu
cd "$(dirname "$0")/.."
. ./build/sources.sh
dir=$(mktemp -d); trap 'rm -rf "$dir"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections -fno-builtin-fprintf
if [ "${SANITIZE:-0}" = 1 ]; then set -- "$@" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer; fi
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" tests/poollatpublishmatch.c src/lib/evline.c src/proto/whyen.c src/lib/jsonw.c $(profile_var PLATFORM_SRC) \
    src/proto/vless/vldial.c src/proto/vless/vless_proto.c src/proto/vless/vision.c \
    -Wl,--gc-sections,--wrap=fprintf,--wrap=__fprintf_chk,--wrap=pthread_mutex_lock -pthread -ldl -o "$dir/check"
python3 -B - "$dir" <<'PY'
import json, subprocess, sys
from pathlib import Path
p = Path(sys.argv[1]); first, last = p/'first', p/'last'
r = subprocess.run([p/'check',last,first], timeout=12)
if r.returncode not in (0,1): sys.exit(f'fixture exited unexpectedly: {r.returncode}')
a,b = (json.loads(f.read_text()) for f in (first,last))
for s in (a,b):
    name = '🇫🇮 📱 ⭐️ ✨ Мобильный узел Финляндия #1'
    assert s['node'] == s['exits'][0]['node'] == name and all(v['name'] == name for v in s['active'])
    print('scores:', s['latency'], 'stats:', s['lat_stat']['nodes'])
    if s['up'] is not True or [v['index'] for v in s['active']] != [0,1]: sys.exit('incorrect active set')
for s,scores,loss in ((a,[31,57],0),(b,[-1,-1],100)):
    for i,score in enumerate(scores):
        if (s['latency'][str(i)] != score or
            s['lat_stat']['nodes'][str(i)] != dict(ms=max(score,0), jitter=0, loss=loss)):
            sys.exit('score and statistics are not from the same completed round')
if r.returncode: sys.exit('blocked flow selection during status I/O')
print('PASS: both writes allow flow progress; both files have coherent old/new scores')
PY
