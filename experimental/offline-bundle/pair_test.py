"""Private, stopped v2.7.0 installation -> managed Linux pair -> offline recovery."""
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import signal
import shutil
import stat
import socket
import subprocess
import sys
import tarfile
import tempfile

import bundle
import managed_test as ui
from prototype_test import core, free_port, roundtrip, server, socks_flow
from socks_loopback_test import connect, greeting, request, response

HERE = Path(__file__).parent.resolve()
CLI = HERE / 'bundle.py'
PAIR = HERE / 'pair_v27.py'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def index(folder, manifest):
    manifest.write_text(json.dumps({str(p.relative_to(folder)): digest(p)
                                    for p in folder.rglob('*') if p.is_file()}))


def run(*args, reject=False):
    r = subprocess.run([sys.executable, '-B', *args], capture_output=True, timeout=15, text=True)
    assert r.returncode == int(reject), (r.stdout, r.stderr)
    return r.stdout.strip()


def smoke(root, software, state, port, apply=False, revision=1):
    doc = json.loads((state/'local.json').read_bytes())
    assert [r['name'] for r in doc['routing']['rules']] == ['deny', 'permit']
    key = secrets.token_hex(32)
    path = root / 'key'
    path.write_text(key)
    path.chmod(0o600)
    startup = state / 'journal'
    startup.mkdir(mode=0o700, exist_ok=True)
    ui.ASSETS = software / 'assets'
    with core(str(software/'core'), root, doc, startup, revision), ui.host(software/'ui', root, path) as url:
        cookie, csrf = ui.login(url, key)
        snap = ui.request(url, 'v1/config', 200, cookie=cookie)[0]
        assert snap['revision'] == revision
        block = copy.deepcopy(doc)
        block['routing']['rules'][0]['enabled'] = True
        assert snap['document'] == (doc if revision == 1 else block)
        with server() as target:
            if revision == 1:
                with socks_flow(port, target) as stream:
                    roundtrip(stream)
            if apply:
                payload = {'base_revision': revision, 'document': block}
                for action in ('validate', 'apply'):
                    ui.request(url, 'v1/config/'+action, 200, payload, cookie, csrf)
            if apply or revision > 1:
                with connect(port) as stream:
                    greeting(stream)
                    stream.sendall(request(target))
                    assert response(stream) != 0


def supervised(root, pair, output, plan, candidate, revision, crash=False):
    key = secrets.token_hex(32)
    auth = root / 'service-admin'
    auth.write_text(key)
    auth.chmod(0o600)
    command = [sys.executable, '-B', HERE/'pair_service.py', *pair[1:], '--candidate', candidate,
               '--package-manifest', root/'package.json', '--signature', root/'signature',
               '--public-key', root/'public', '--admin-file', auth, '--expected', plan['expected'],
               '--prepared', output]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            assert select.select([proc.stdout], [], [], 12)[0]
            line = proc.stdout.readline()
            assert line and key.encode() not in line, proc.stderr.read()
            ready = json.loads(line)
            assert ready['generation'] == candidate and ready['revision'] == revision
            assert ready['url'].startswith('http://127.0.0.1:')
            url = ready['url'].rstrip('/')
            cookie, _ = ui.login(url, key)
            assert ui.request(url,'v1/config',200,cookie=cookie)[0]['revision'] == revision
            run(*pair, 'rollback', '--candidate', candidate, '--candidate-manifest',
                output/'manifest.json', reject=True)
            assert proc.poll() is None
            if crash:
                os.kill(ready['ui'], signal.SIGKILL)
            else:
                proc.terminate()
            out, errors = proc.communicate(timeout=10)
            assert not out and key.encode() not in errors
            assert proc.returncode == int(crash), errors
            if crash:
                assert b'a managed process exited' in errors
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)


def exercise(root, baseline, binary, host, assets):
    meta = json.loads((baseline/'baseline.json').read_text())
    archive = baseline/'rollback.tar'
    assert meta['commit'] == 'c635ca338fc07961d298f702c57d61bad4a58e23' and meta['rollback'] == digest(archive)
    prefix, old, package, output = (root/name for name in ('prefix','gateway','package','staged'))
    prefix.mkdir(mode=0o700)
    (old/'state').mkdir(parents=True)
    with tarfile.open(archive) as tf:
        (old/'core').write_bytes(tf.extractfile('core/steerd').read())
    (old/'state/FORMAT').write_bytes(b'steer-legacy-v2.7.0\n')
    legacy = dict(version=2, lan=dict(devices=['br-lan']),
                  outputs=dict(allow=dict(kind='direct'), stop=dict(kind='block')),
                  rules=[dict(name='deny',enabled=False,to='all',out='stop'),
                         dict(name='permit',to='all',out='allow')])
    raw = json.dumps(legacy).encode()
    (old/'state/spec.json').write_bytes(raw)
    package.mkdir()
    shutil.copy(binary, package/'core')
    shutil.copy(host, package/'ui')
    shutil.copytree(assets, package/'assets')
    original, release = root/'v27.json', root/'package.json'
    index(old, original)
    index(package, release)
    cli = (CLI,'--prefix',prefix)
    before = run(*cli,'install',old,'--manifest',original)
    spec = Path(run(*cli,'state-dir'))/'spec.json'
    ownership = spec.stat()
    port = free_port()
    pair = (PAIR,'--prefix',prefix,'--generation',before,'--manifest',original,'--port',str(port))
    plan = json.loads(run(*pair,'plan'))
    assert plan['spec'] == digest(spec) and plan['capture'] == 'retain-v2.7'
    params = ('--package-manifest',release,'--out',output,'--expected',plan['expected'])
    run(*pair,'prepare','--package',package,*params)
    assert run(*cli,'status') == before
    staged = output/'files'
    assert (staged/'state/legacy/spec.json').read_bytes() == raw
    assert digest(staged/'legacy-gateway-v2') == digest(old/'core')
    # Exercise the actual candidate in scratch space before changing selection.
    trial = root/'validation'
    shutil.copytree(staged, trial)
    for name in ('core','ui'):
        (trial/name).chmod(0o500)
    smoke(root, trial, trial/'state', port)
    spec.write_bytes(raw+b'\n')
    run(*pair,'activate',*params,reject=True)
    spec.write_text(json.dumps(dict(legacy, dns={'mode':'realip'})))
    run(*pair,'plan',reject=True)
    spec.write_bytes(raw)
    ui_bytes = (staged/'ui').read_bytes()
    (staged/'ui').write_bytes(b'changed')
    run(*pair,'activate',*params,reject=True)
    assert run(*cli,'status') == before
    (staged/'ui').write_bytes(ui_bytes)
    signing,public,signature=(root/name for name in ('signing','public','signature'))
    def openssl(*argv):
        subprocess.run(['openssl',*argv],check=True,capture_output=True,timeout=5)
    openssl('genpkey','-algorithm','ED25519','-out',signing)
    openssl('pkey','-in',signing,'-pubout','-outform','DER','-out',public)
    openssl('pkeyutl','-sign','-inkey',signing,'-rawin','-in',release,'-out',signature)
    checked=(*pair,'activate-checked',*params,'--public-key',public,'--signature',signature)
    original_sig=signature.read_bytes()
    signature.write_bytes(bytes(64))
    run(*checked,reject=True)
    signature.write_bytes(original_sig)
    before_files=set((prefix/'states').iterdir())
    before_code=set((prefix/'generations').iterdir())
    with socket.socket() as busy:
        busy.bind(('127.0.0.1',port))
        busy.listen(1)
        run(*checked,reject=True)
    assert run(*cli,'status')==before
    assert set((prefix/'states').iterdir())==before_files
    assert set((prefix/'generations').iterdir())==before_code
    run(*checked)
    after = run(*cli,'status')
    assert after != before
    state = Path(run(*cli,'state-dir'))
    retry = (*pair,'resume-activate',*params)
    run(*pair,'activate',*params,reject=True)
    assert run(*retry) == after
    local = state/'local.json'
    seed = local.read_bytes()
    local.write_bytes(seed+b'\n')
    run(*retry,reject=True)
    assert local.read_bytes() == seed+b'\n' and run(*cli,'status') == after
    local.write_bytes(seed)
    spec.write_bytes(raw+b'\n')
    run(*retry,reject=True)
    spec.write_bytes(raw)
    run(*retry[:-1],'a'*64,reject=True)
    assert run(*retry) == after
    # Exercise both possible post-crash pointers regardless of ext4 timing.
    run(*pair,'rollback','--candidate',after,'--candidate-manifest',output/'manifest.json')
    assert run(*cli,'status') == before
    after = run(*retry)
    assert run(*cli,'status') == after and after != before
    assert run(*retry) == after
    state = Path(run(*cli,'state-dir'))
    smoke(root, prefix/after, state, port, apply=True)
    run(*retry,reject=True)
    manifest = output/'manifest.json'
    selection = ('--generation',after,'--manifest',manifest)
    assert run(*cli,'remove',*selection) == 'none'
    run(*retry,reject=True)
    assert run(*cli,'restore',*selection) == after
    smoke(root, prefix/after, state, port, revision=2)
    supervised(root, pair, output, plan, after, 2, crash=True)
    supervised(root, pair, output, plan, after, 2)
    print('PASS signed service restart, revision 2, exclusion of concurrent rollback and child exit')
    revert = (*pair,'rollback','--candidate',after,'--candidate-manifest',manifest)
    spec.write_bytes(raw+b'\n')
    run(*revert,reject=True)
    assert run(*cli,'status') == after
    spec.write_bytes(raw)
    # No feed, unpacked binaries or downloads are needed for rollback.
    for folder in (old, package, staged):
        folder.rename(folder.with_name(folder.name+'-offline'))
    run(*revert)
    assert run(*cli,'status') == before and spec.read_bytes() == raw
    assert (spec.stat().st_uid,spec.stat().st_gid,stat.S_IMODE(spec.stat().st_mode)) == (
        ownership.st_uid,ownership.st_gid,0o600)
    version = subprocess.check_output([prefix/'active/core','version','--json'], timeout=5)
    assert json.loads(version)['core'] == '2.7.0'
    print('PASS 2.7 inventory, plan, retained gateway, failed/stale switch, activation replay, real Core/UI, remove, restore, revision 2 and offline rollback')


def extended(root, baseline):
    old = root / 'extended'
    prefix = root / 'prefix-extra'
    prefix.mkdir(mode=0o700)
    with tarfile.open(baseline / 'rollback.tar') as tf:
        for name in sorted(bundle.NET1_FILES | {'core'}):
            src = {'core': 'core/steerd', bundle.NET1_LIBRARY: 'shared/libs2p-net.so.1'}.get(
                name, name.replace('legacy/', 'shared/'))
            path = old / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(tf.extractfile(src).read())
    raw = b"""version: 2
lan:
  devices:
    - br-lan
outputs:
  stop:
    kind: block
rules:
  - name: deny
    to: all
    out: stop
"""
    data = {'FORMAT': b'steer-legacy-v2.7.0\n', 'spec.yaml': raw, 'subs/default.txt': b'opaque',
            'lists/custom/demo.lst': b'example.test\n', 'plugins/state.json': b'{}', 'awg/wg0.conf': b'private'}
    for name, value in data.items():
        dest = old / 'state' / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(value)
    original, out = root / 'extended.json', root / 'extended-stage'
    index(old, original)
    cli = (CLI, '--prefix', prefix)
    before = run(*cli, 'install', old, '--manifest', original)
    source = Path(run(*cli, 'state-dir'))
    pair = (PAIR, '--prefix', prefix, '--generation', before, '--manifest', original, '--port', str(free_port()))
    for invalid in (raw + b'version: 2\n', raw.replace(b'block', b'&ref block'), raw.replace(b'all', b'unknown')):
        (source / 'spec.yaml').write_bytes(invalid)
        run(*pair, 'plan', reject=True)
    (source / 'spec.yaml').write_bytes(raw)
    (source / 'spec.json').write_bytes(raw)
    run(*pair, 'plan', reject=True)
    (source / 'spec.json').unlink()
    plan = json.loads(run(*pair, 'plan'))
    assert set(plan['runtime']) == bundle.NET1_FILES and set(plan['retained']) == data.keys() - {'FORMAT','spec.yaml'}
    args = ('--package-manifest', root/'package.json', '--out', out, '--expected', plan['expected'])
    run(*pair, 'prepare', '--package', root/'package-offline', *args)
    checked = (*pair, 'activate-checked', *args, '--public-key', root/'public', '--signature', root/'signature')
    kept = source / 'subs/default.txt'
    kept.write_bytes(b'changed')
    run(*checked, reject=True)
    assert run(*cli, 'status') == before
    kept.write_bytes(data['subs/default.txt'])
    run(*checked)
    after = run(*cli, 'status')
    assert after != before and run(*pair, 'resume-activate', *args) == after
    backup = Path(run(*cli, 'state-dir')) / 'legacy'
    for name, value in data.items():
        if name != 'FORMAT':
            assert (backup/name).read_bytes() == value
    for name in bundle.NET1_FILES:
        assert digest(prefix/after/name) == digest(old/name)
    rollback = (*pair, 'rollback', '--candidate', after, '--candidate-manifest', out/'manifest.json')
    (backup/'awg/wg0.conf').write_bytes(b'changed')
    run(*rollback, reject=True)
    (backup/'awg/wg0.conf').write_bytes(data['awg/wg0.conf'])
    run(*rollback)
    assert run(*cli, 'status') == before
    assert all((source/name).read_bytes() == value for name, value in data.items())
    print('PASS YAML, complete net1, retained state, signed block policy, stale inputs, resume, rollback')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work:
        try:
            exercise(Path(work), *(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
            extended(Path(work), Path(sys.argv[1]).resolve(strict=True))
        finally:
            for base, _, _ in os.walk(work):
                os.chmod(base, 0o700)
