#!/bin/sh
# Bootstrap OOM, partial/complete exhaustion, and strict UTF-8 down frames.
set -eu
cd "$(dirname "$0")/.."; . build/sources.sh
d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
set -- -O2 -Wall -Wextra -Werror -UNDEBUG -ffunction-sections -fdata-sections
for inc in $(profile_var INC_DIRS); do set -- "$@" "-I$inc"; done
${CC:-cc} "$@" tests/poolstartreason.c src/tunnel/pool.c src/lib/evline.c src/proto/whyen.c $(profile_var LOG_SRC) \
  -Wl,--gc-sections,--wrap=malloc,--wrap=calloc,--wrap=pthread_create -pthread -ldl -o "$d/check"
python3 -B - "$d/check" <<'PY'
import json, os, struct, subprocess, sys
mx = 2 ** (8 * struct.calcsize('P')) - 1
for mode, why in enumerate(['ни один узел подписки не отвечает', *['нет памяти для начала проверок: 0 из 2']*2,
                            'не удалось запустить проверку: проверены 2 из 65536', 'нет узлов для проверки',
                            f'не удалось запустить проверку: проверены {mx-1} из {mx}']):
    with subprocess.Popen([sys.argv[1],str(mode)], env=dict(os.environ,STEER_EVENT_FD='1'), stdout=subprocess.PIPE) as p:
        limit = os.fpathconf(p.stdout.fileno(), 'PC_PIPE_BUF')
        out, _ = p.communicate(timeout=5)
        if (p.returncode or not out.endswith(b'\n') or out.count(b'\n') != 1 or len(out) > limit
                or len(why.encode()) >= 200 or json.loads(out.decode('utf-8')) != {'ev':'down','why':why}):
            sys.exit(f'FAIL {mode}: {out!r}')
        print(mode,len(out),limit,why)
PY
