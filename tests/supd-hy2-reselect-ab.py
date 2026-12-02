#!/usr/bin/env python3
"""Optional offline latency gate: OLD_PKG NEW_PKG HY2_SERVER (same host and inputs).

Run on an idle host. Both rounds delegate namespace isolation, PID/socket
attribution, watched events and GET integrity to the unmodified packaged gate.
The auth-to-auth interval bounds, but does not measure, reap-to-fork.
"""
import argparse
import json
import subprocess
from pathlib import Path


def measure(label, pkg, server):
    gate = Path(__file__).with_name('hy2-supervised-recovery-netns.sh')
    with subprocess.Popen(['sh', gate, 'positive', pkg, server], stdout=subprocess.PIPE,
                          text=True) as proc:
        rows = []
        for line in proc.stdout:
            row = json.loads(line)
            print(json.dumps(dict(run=label, **row)), flush=True)
            rows.append(row)
        if proc.wait() or not rows or rows[-1]['stage'] != 'PASS':
            raise SystemExit(f'{label}: packaged recovery gate did not pass')
    down, = [r for r in rows if r['stage'] == 'ctl' and r['event']['ev'] == 'helper-down']
    first, second, *_ = [r for r in rows if r['stage'] == 'spare-/auth']
    get, = [r for r in rows if r['stage'] == 'fresh-GET']
    return {'auth_to_auth_s': round(second['t'] - first['t'], 3),
            'down_to_get_s': round(get['t'] - down['t'], 3)}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('old_pkg', 'new_pkg', 'hy2_server'):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    a = measure('A', args.old_pkg, args.hy2_server)
    b = measure('B', args.new_pkg, args.hy2_server)
    print(json.dumps({'stage': 'comparison', 'A': a, 'B': b}), flush=True)
    # A includes the five-second crash timer. Allow considerable scheduling noise,
    # but neither two old builds nor two fast builds should satisfy this gate.
    if not (a['auth_to_auth_s'] >= 4.9 and b['auth_to_auth_s'] < 3 and
            a['down_to_get_s'] - b['down_to_get_s'] > 3):
        raise SystemExit('missing bounded fast restart or no corresponding DOWN-to-GET gain')
