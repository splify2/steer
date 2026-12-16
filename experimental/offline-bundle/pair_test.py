"""Private, stopped v2.7.0 installation -> managed Linux pair -> offline recovery."""
import copy
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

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
    run(*pair,'activate',*params)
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


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work:
        try:
            exercise(Path(work), *(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
        finally:
            for base, _, _ in os.walk(work):
                os.chmod(base, 0o700)
