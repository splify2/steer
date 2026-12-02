#!/usr/bin/env python3
"""Проверки драйвера без root и netns; не измерения."""
import collections
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

import run
from lab import redir_binding
from traffic import corpus


def continuation():
    a = run.arguments(['--suite', 'direct', '--only', '^direct-v4-(bare|ip|realip|fakeip)-off$', '--repeats', '1'])
    cells = run.plan(a)
    assert [c['mode'] for c in cells] == ['bare', 'ip', 'realip', 'fakeip']
    spawn = subprocess.Popen
    with TemporaryDirectory() as tmp:
        log = Path(tmp)
        seen = []

        def start(cmd, **kw):
            c = json.loads(cmd[cmd.index('--inner')+3])
            seen.append(c['key'])
            if c['mode'] == 'ip':
                return spawn([sys.executable, '-c', 'import sys; sys.stderr.write("perf230: BAD TEST\\n"); sys.exit(2)'], **kw)
            if c['mode'] in ('bare', 'fakeip'):
                d = log/f'{c["key"]}-001'
                d.mkdir()
                (d/'sample.json').write_text(json.dumps({'repeat': 1, 'proof': {}, 'metrics': {'udp_received_pps': 123}}))
            return spawn([sys.executable, '-c', 'pass'], **kw)

        with patch('subprocess.Popen', side_effect=start), redirect_stderr(io.StringIO()):
            report = dict(plan=cells, cells=run.cell_records(cells), samples={c['key']: [] for c in cells}, summary={})
            writes = []
            rc = run.collect(report, None, False, lambda c: run.run_cell(a, c, '0,1', '[]', log, [], {}),
                             lambda: writes.append([v['status'] for v in report['cells'].values()]))
        assert rc == 1 and report['status'] == 'failed' and len(writes) == len(seen) == 4
        assert report['failed'] == ['direct-v4-ip-off', 'direct-v4-realip-off']
        assert report['summary']['direct-v4-bare-off']['udp_received_pps']['median'] == 123
        assert report['cells']['direct-v4-fakeip-off']['status'] == 'measured'
        one, = report['cells']['direct-v4-ip-off']['failures']
        assert one['reason'] == 'BAD TEST' and one['exit_code'] == 2 and one['repeat'] == 1
        assert 'без sample.json' in report['cells']['direct-v4-realip-off']['failures'][0]['reason']
    for enforce in (False, True):
        base, cand = cells[:2]
        key = base['key']
        report = dict(plan=cells[:2], cells=run.cell_records(cells[:2]), samples={c['key']: [] for c in cells[:2]}, summary={})
        with redirect_stderr(io.StringIO()):
            rc = run.collect(report, None, enforce, lambda c: (
                {'proof': {}, 'metrics': {'udp_received_pps': 100 if c['key'] == key else 80}}, None), lambda: None)
        assert report['status'] == 'thresholds-missed' and rc == int(enforce)
        with redirect_stderr(io.StringIO()):
            report = dict(plan=[cand], cells=run.cell_records([cand]), samples={cand['key']: []}, summary={})
            rc = run.collect(report, None, enforce, lambda _: (None, {'reason': 'forced'}), lambda: None)
        assert report['status'] == 'failed' and rc == 1
    assert redir_binding('elements = { 0x00100000 : 9480, 0x00200000 : 9481 }', 0x100000, 9480)
    assert not redir_binding('elements = { 0x00200000 : 9480 }', 0x100000, 9480)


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
    continuation()
    print('perf230: планы, корпус, агрегация, проверка карты и продолжение после ошибки — без сети')


if __name__ == '__main__':
    main()
