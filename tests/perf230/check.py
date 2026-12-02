#!/usr/bin/env python3
"""Проверки драйвера без root и netns; не измерения."""
import collections
from contextlib import redirect_stdout
import io
import json
from unittest.mock import patch

import run
from traffic import corpus


def main():
    with patch('os.geteuid', return_value=65534), patch('subprocess.Popen', side_effect=AssertionError('spawn')):
        for suite, n in [('direct', 20), ('p2p', 6), ('failover', 16), ('resources', 9), ('all', 51)]:
            out = io.StringIO()
            with redirect_stdout(out):
                assert run.outer([suite, '--dry-run', '--repeats', '2', '--steer-bin', '/missing/steerd']) == 0
            result = json.loads(out.getvalue())
            assert result['status'] == 'plan-only' and len(result['plan']) == n
            assert result['samples_planned'] == 2*n
            planned = list(run.schedule(result['plan']))
            assert {r['repeat'] for r in planned} == {1, 2}
            assert len({(r['key'], r['repeat']) for r in planned}) == 2*n
            out = io.StringIO()
            with redirect_stdout(out):
                assert run.outer([suite, '--list']) == 0
            assert len(out.getvalue().splitlines()) == n

    cells = run.plan(run.arguments(['all']))
    assert sum(r['n'] for r in cells) == 1295
    assert collections.Counter(r['n'] for r in cells if r['suite'] == 'failover') == {100: 10, 20: 6}
    assert run.summarize([{'metrics': {'value': n}} for n in list(range(1, 21))+[None]]) == {
        'value': {'n': 20, 'missing': 1, 'median': 10.5, 'p95': 19}}
    chosen = run.plan(run.arguments(['direct', '--repeats', '1', '--filter', '^direct-v4-(bare|ip)-off$']))
    raw = {'direct-v4-bare-off': {'tcp_up_p1_mbit_s': 100, 'udp_received_pps': 100, 'udp_loss_pct': 0},
           'direct-v4-ip-off': {'tcp_up_p1_mbit_s': 98, 'udp_received_pps': 94, 'udp_loss_pct': 0}}
    samples = {k: [{'metrics': r, 'proof': {}}] for k, r in raw.items()}
    report = {'plan': chosen, 'samples': samples, 'summary': {k: run.summarize(v) for k, v in samples.items()}}
    run.score(report)
    assert not report['incomplete']
    assert {g['metric']: g['met'] for g in report['goals']} == {'tcp_up_p1_mbit_s': True, 'udp_received_pps': False}
    assert report['pct_of_bare']['direct-v4-ip-off']['udp_loss_pct']['median'] is None
    a, b = corpus(), corpus()
    assert a == b and len(a) == 44
    assert b''.join(a['bt-split'][1]) == a['tcp-bt-handshake'][1][0]
    assert len(a['mse-first'][1][0]) == 113
    assert all(not a[k][3] for k in ('quic-initial', 'https-clienthello', 'dns-plain', 'rtp-voip', 'game-udp'))
    print('perf230: 4 матрицы, N, агрегация, пороги и корпус проверены без сети')


if __name__ == '__main__':
    main()
