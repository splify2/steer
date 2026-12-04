"""Compile an actual plugin manifest on the stock controller; never load nft rules."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def main(root):
    tmp = Path(root)
    binary = Path(os.environ.get('STEER', 'build/steerd')).resolve()
    plugin = tmp/'plugins/recheck'
    shutil.copytree('plugins/recheck', plugin)
    manifest = plugin/'plugin.json'
    manifest.write_text(manifest.read_text().replace('@VERSION@', '0.2.1'))
    (plugin/'bin').mkdir()
    adapter = plugin/'bin/adapter'
    # The helper's option validation and lifecycle are tested separately in Go.
    adapter.write_text('#!/bin/sh\n[ "$1" = check ]\n'); adapter.chmod(0o755)
    state = tmp/'state'; state.mkdir(); etc = tmp/'etc'; etc.mkdir()
    env = dict(os.environ, STEER_PLUGINS_ROOT=str(plugin.parent), STEER_PLUGINS_ETC=str(etc))
    spec = tmp/'spec'
    args = ['--spec', spec, '--state-dir', state]
    def run(*cmd, error=None):
        proc = subprocess.run([binary, *cmd, *args], env=env, capture_output=True, text=True)
        if error:
            assert proc.returncode and error in proc.stderr, (proc.returncode, proc.stderr)
        else:
            assert proc.returncode == 0, proc.stderr
        return proc.stdout
    source = '''version: 2
lan: {devices: [lo]}
outputs:
  learn: {kind: recheck, interface: lo, on_fail: direct}
  secure: {kind: recheck, on_fail: drop}
rules: [{name: chosen, to: all, out: learn}]
'''
    spec.write_text(source)
    rules = run('apply', '--dry-run'); assert rules == run('apply', '--dry-run')
    alloc = json.loads((etc/'alloc.json').read_text())['outputs']
    queues = [alloc['recheck/'+name]['queues'] for name in ('learn', 'secure')]
    assert len(set(queues[0]+queues[1])) == 4
    for i, (q, w) in enumerate(queues):
        prefix = [l for l in rules.splitlines() if f'queue num {q} ' in l]
        assert len(prefix) == 2 and all(('bypass' in l) == (i == 0) for l in prefix), prefix
        for window in ('original packets 1-12', 'reply packets 1-8'):
            assert any(window in l for l in prefix)
        watch = [l for l in rules.splitlines() if f'queue num {w} bypass' in l]
        assert len(watch) == 4 and all('meta l4proto tcp' in l and '0x0ff01000 ==' in l for l in watch)
        assert all(any(window in l for l in watch) for window in ('original packets 13-65', 'reply packets 9-65', 'original packets > 65 tcp flags', 'reply packets > 65 tcp flags'))
        mark = f'0x00{i+1}00000'
        assert f'ct mark and 0x0ff00000 == {mark} ct mark set ct mark or 0x80000000' in rules
    for text in ('output priority -401', 'meta mark and 0xe0000000 == 0xe0000000 notrack', 'postrouting priority 104', '0x00101000', 'meta mark set mark and 0xbfffffff queue'):
        assert text in rules, text
    stale = state/'plugin/recheck/learn.status.json'; stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text('{"pid":2147483647,"ready":true,"epoch":3}')
    status = json.loads(run('status'))['outputs']['learn']
    assert 'state' not in status['plugin'] and not status['up']
    stale.write_text(json.dumps({'pid': os.getpid(), 'ready': True, 'epoch': 3}))
    status = json.loads(run('status'))['outputs']['learn']
    assert status['plugin']['state']['epoch'] == 3 and not status['up']
    assert [status['queue'], status['watch_queue']] == queues[0]
    diag = subprocess.run([binary.with_name('diagsim'), 'diag', *args], env=env, capture_output=True, text=True)
    checks = json.loads(diag.stdout)['checks']
    assert sum(c['id'] == 'queue_handler' and c['verdict'] == 'fail' for c in checks) == 2
    assert any(c['id'] == 'queue_fw4_offload' for c in checks)
    for key, error in [('on_fail: zapret','direct или drop'), ('opts_file: /old','interface'), ('queue-len: 0','queue-len')]:
        spec.write_text(source.replace('on_fail: direct', key)); run('apply','--dry-run', error=error)
    spec.write_text('{"schema":1,"outputs":{"old":{"kind":"recheck","opts_file":"/old"}}}')
    run('apply','--dry-run', error='перенесите параметры opts_file')
    spec.write_text(source)
    m = json.loads(manifest.read_text()); m['steer']['kinds'][0]['queue_handler']['probe_bit'] = '0x100000'
    manifest.write_text(json.dumps(m)); run('apply', '--dry-run', error='queue_handler')
    print('recheckmatch: правила, ресурсы, состояние, миграция и отказы OK')


with tempfile.TemporaryDirectory() as root:
    main(root)
