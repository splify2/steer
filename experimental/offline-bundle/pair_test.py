"""Private, stopped v2.7.x installation -> managed Linux pair -> offline recovery."""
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
from types import SimpleNamespace

import bundle
import managed_test as ui
import pair_service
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
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifications:
        address = str(root/('notify-' + secrets.token_hex(4)))
        notifications.bind(address)
        notifications.settimeout(4)
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=dict(os.environ, NOTIFY_SOCKET=address)) as proc:
            try:
                assert select.select([proc.stdout], [], [], 12)[0]
                line = proc.stdout.readline()
                assert line and key.encode() not in line, proc.stderr.read()
                assert notifications.recv(64) == b'READY=1'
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
                assert notifications.recv(64) == b'STOPPING=1'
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
    release = {'c635ca338fc07961d298f702c57d61bad4a58e23':'2.7.0',
               '1510164aa0fcd1c9319c8d98608c44f8f37fbce7':'2.7.1',
               'fc4a70fd3df6b5ec03916c0b3f0b078fab38ae40':'2.7.2'}[meta['commit']]
    assert meta['tag'] == 'v'+release and meta['rollback'] == digest(archive)
    prefix, old, package, output = (root/name for name in ('prefix','gateway','package','staged'))
    prefix.mkdir(mode=0o700)
    (old/'state').mkdir(parents=True)
    with tarfile.open(archive) as tf:
        (old/'core').write_bytes(tf.extractfile('core/steerd').read())
    (old/'state/FORMAT').write_bytes(f'steer-legacy-v{release}\n'.encode())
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
    original, package_manifest = root/'v27.json', root/'package.json'
    index(old, original)
    index(package, package_manifest)
    cli = (CLI,'--prefix',prefix)
    before = run(*cli,'install',old,'--manifest',original)
    spec = Path(run(*cli,'state-dir'))/'spec.json'
    ownership = spec.stat()
    port = free_port()
    pair = (PAIR,'--prefix',prefix,'--generation',before,'--manifest',original,'--port',str(port))
    plan = json.loads(run(*pair,'plan'))
    assert plan['spec'] == digest(spec) and plan['capture'] == 'retain-v2.7'
    params = ('--package-manifest',package_manifest,'--out',output,'--expected',plan['expected'])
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
    openssl('pkeyutl','-sign','-inkey',signing,'-rawin','-in',package_manifest,'-out',signature)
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
    assert json.loads(version)['core'] == release
    print('PASS 2.7 inventory, plan, retained gateway, failed/stale switch, activation replay, real Core/UI, remove, restore, revision 2 and offline rollback')


def extended(root, baseline):
    release = json.loads((baseline/'baseline.json').read_text())['tag'][1:]
    runtime = bundle.NET1_BY_RELEASE[release]
    old = root / 'extended'
    prefix = root / 'prefix-extra'
    prefix.mkdir(mode=0o700)
    with tarfile.open(baseline / 'rollback.tar') as tf:
        for name in sorted(runtime | {'core'}):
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
    data = {'FORMAT': f'steer-legacy-v{release}\n'.encode(), 'spec.yaml': raw, 'subs/default.txt': b'opaque',
            'lists/custom/demo.lst': b'example.test\n', 'plugins/state.json': b'{}', 'awg/wg0.conf': b'private'}
    for name, value in data.items():
        dest = old / 'state' / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(value)
    original, out = root / 'extended.json', root / 'extended-stage'
    index(old, original)
    cli = (CLI, '--prefix', prefix)
    mixed = json.loads(original.read_text())
    for name in bundle.NET1_PATHS - runtime:
        mixed[name] = '0' * 64
    invalid_index = root/'mixed.json'
    invalid_index.write_text(json.dumps(mixed))
    run(*cli, 'install', old, '--manifest', invalid_index, reject=True)
    other = next(tag for tag in bundle.NET1_BY_RELEASE if tag != release)
    (old/'state/FORMAT').write_text(f'steer-legacy-v{other}\n')
    index(old, invalid_index)
    wrong = run(*cli, 'install', old, '--manifest', invalid_index)
    run(PAIR, '--prefix', prefix, '--generation', wrong, '--manifest', invalid_index,
        '--port', str(free_port()), 'plan', reject=True)
    run(*cli, 'remove', '--generation', wrong, '--manifest', invalid_index)
    (old/'state/FORMAT').write_bytes(data['FORMAT'])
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
    assert set(plan['runtime']) == runtime and set(plan['retained']) == data.keys() - {'FORMAT','spec.yaml'}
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
    for name in runtime:
        assert digest(prefix/after/name) == digest(old/name)
    rollback = (*pair, 'rollback', '--candidate', after, '--candidate-manifest', out/'manifest.json')
    (backup/'awg/wg0.conf').write_bytes(b'changed')
    run(*rollback, reject=True)
    (backup/'awg/wg0.conf').write_bytes(data['awg/wg0.conf'])
    run(*rollback)
    assert run(*cli, 'status') == before
    assert all((source/name).read_bytes() == value for name, value in data.items())
    print('PASS YAML, complete net1, retained state, signed block policy, stale inputs, resume, rollback')


def providers(root, baseline):
    release = json.loads((baseline/'baseline.json').read_text())['tag'][1:]
    runtime = bundle.NET1_BY_RELEASE[release] | bundle.PROVIDER_METADATA
    work = root/'external'
    old, prefix, package = work/'old', work/'prefix', work/'package'
    prefix.mkdir(mode=0o700,parents=True)
    shutil.copytree(root/'package-offline',package)
    with tarfile.open(baseline/'rollback.tar') as tf:
        for name in sorted(runtime | {'core'}):
            src = {'core':'core/steerd',bundle.NET1_LIBRARY:'shared/libs2p-net.so.1'}.get(
                name, name.replace('legacy/', 'shared/'))
            path = old/name
            path.parent.mkdir(parents=True,exist_ok=True)
            path.write_bytes(tf.extractfile(src).read())
    shutil.copytree(old/'legacy',package/'legacy')
    spec = dict(version=2, lan=dict(devices=['br-lan']),
                outputs=dict(wan=dict(kind='interface',device='wan0'),
                             relay=dict(kind='tunnel',protocol='socks',subscription='subs/node.txt',over='wan')),
                rules=[dict(name='forward',to='all',out='relay')])
    (old/'state/subs').mkdir(parents=True)
    (old/'state/subs/node.txt').write_text('socks://192.0.2.1:8080\n')
    (old/'state/FORMAT').write_text(f'steer-legacy-v{release}\n')
    (old/'state/spec.json').write_text(json.dumps(spec))
    original, manifest = work/'original', work/'manifest'
    index(old,original)
    index(package,manifest)
    cli = (CLI,'--prefix',prefix)
    before = run(*cli,'install',old,'--manifest',original)
    pair = (PAIR,'--prefix',prefix,'--generation',before,'--manifest',original,'--port',
            str(free_port()),'--migrate-policy')
    plan = json.loads(run(*pair,'plan'))
    assert plan['dependencies'] == ['subs/node.txt']
    args = ('--out', work/'stage','--expected',plan['expected'])
    run(*pair,'prepare','--package',package,*args,'--package-manifest',root/'package.json',reject=True)
    args += ('--package-manifest',manifest)
    run(*pair,'prepare','--package',package,*args)
    subprocess.run(['openssl','pkeyutl','-sign','-rawin','-inkey',root/'signing','-in',manifest,
                    '-out',work/'signature'],check=True)
    checked = (*pair,'activate-checked',*args,'--public-key',root/'public','--signature',work/'signature')
    helper = work/'stage/files/legacy/plugins/proxy/bin/proxy'
    raw = helper.read_bytes()
    helper.write_bytes(b'changed')
    run(*checked,reject=True)
    helper.write_bytes(raw)
    run(*checked)
    after = run(*cli,'status')
    state = bundle.state_path(prefix,after)
    assert json.loads((state/'lan.json').read_bytes())['outputs']['relay'] == spec['outputs']['relay']
    run(*pair,'rollback','--candidate',after,'--candidate-manifest',work/'stage/manifest.json')
    assert run(*cli,'status') == before
    print('PASS',release,'signed net1, proxy SOCKS over interface, private subscription, dry run and rollback')


def retained(root, baseline):
    release = json.loads((baseline/'baseline.json').read_text())['tag'][1:]
    with tarfile.open(baseline/'rollback.tar') as tf:
        engine = tf.extractfile('core/steerd').read()
    v1 = {'schema':2,'lan_devices':['br-lan'],'outputs':{
        'direct':{'kind':'direct'},'vpn':{'kind':'interface','device':'wg0','on_fail':'direct'}},
        'channels':[{'name':'a','match':{'prefixes_file':'lists/custom/private.lst'},'out':'vpn'}]}
    v2 = {'version':2, 'lan':{'devices':['br-lan']}, 'clients':{'tv':{'addr':['192.168.1.50']}},
        'lists':{'work':{'domains_file':'lists/custom/private.lst'}},
        'outputs':{'a':{'kind':'interface','device':'wg0','on_fail':'direct','ipv6':'off'},
                   'b':{'kind':'interface','device':'wg1'},
                   'pair':{'kind':'group','members':['b','a'],'pick':'manual','default':'b'},
                   'hop':{'kind':'warp','over':'a'},'deny':{'kind':'block'}},
        'dns':{'mode':'fakeip','export_map':False, 'bootstrap':['192.0.2.53'],
               'upstream':'doh', 'other':'dot',
               'upstreams':{'doh':{'url':'https://dns.test/dns-query','out':'a'},
                            'dot':{'url':'tls://192.0.2.54'}}},
        'rules':[{'name':'first','for':'tv','to':'work','out':'pair','resolve':'realip'},
                 {'name':'last','to':'all','out':'deny'}]}
    for syntax, spec in [('v1',v1),('v2',v2)]:
        work = root/syntax
        prefix, old, output = work/'prefix', work/'old', work/'stage'
        prefix.mkdir(parents=True, mode=0o700)
        state = old/'state'
        (state/'lists/custom').mkdir(parents=True)
        (old/'core').write_bytes(engine)
        (state/'FORMAT').write_text(f'steer-legacy-v{release}\n')
        (state/'spec.json').write_text(json.dumps(spec))
        data = b'192.0.2.0/24\n' if syntax=='v1' else b'example.test\n'
        item = 'lists/custom/private.lst'
        (state/item).write_bytes(data)
        for directory in ('rpcd','ui','splify2'):
            (state/directory).mkdir()
            (state/directory/'settings.json').write_bytes(b'{"private":"not-for-ui"}')
        original = work/'old.json'
        index(old, original)
        cli = (CLI, '--prefix', prefix)
        before = run(*cli, 'install', old, '--manifest', original)
        source = Path(run(*cli,'state-dir'))
        pair = (PAIR, '--prefix',prefix,'--generation',before,'--manifest',original,'--port',str(free_port()))
        run(*pair, 'plan', reject=True)
        pair += ('--retain-policy',)
        (source/item).unlink()
        run(*pair,'plan',reject=True)
        (source/item).write_bytes(data)
        plan = json.loads(run(*pair,'plan'))
        assert plan['syntax']==syntax and plan['local_policy']=='block' and plan['dependencies']==[item]
        assert plan['rules']==len(spec.get('rules',spec.get('channels')))
        assert all(text not in str(plan) for text in ('example.test','not-for-ui','dns.test','192.0.2.53'))
        if syntax=='v2':
            assert plan['upstreams']==2 and plan['clients']==1 and plan['lists']==1
        params = ('--package-manifest',root/'package.json','--out',output,'--expected',plan['expected'])
        run(*pair,'prepare','--package',root/'package-offline',*params)
        checked = (*pair,'activate-checked',*params,'--public-key',root/'public','--signature',root/'signature')
        (source/item).write_bytes(b'changed')
        run(*checked,reject=True)
        assert run(*cli,'status')==before
        (source/item).write_bytes(data)
        run(*checked)
        candidate = run(*cli,'status')
        assert candidate!=before
        local = Path(run(*cli,'state-dir'))
        assert json.loads((local/'local.json').read_bytes())['routing']['default']=='deny'
        assert (local/'legacy'/item).read_bytes()==data
        assert run(*pair,'resume-activate',*params)==candidate
        supervised(root,pair,output,plan,candidate,1)
        run(*pair,'rollback','--candidate',candidate,'--candidate-manifest',output/'manifest.json')
        assert run(*cli,'status')==before
        for path in state.rglob('*'):
            if path.is_file():
                assert path.read_bytes()==(source/path.relative_to(state)).read_bytes()
        print('PASS retained', release, syntax, 'canonical policy, paths, private UI state, signed smoke and rollback')
        migrate = (*pair[:-1], '--migrate-policy')
        if syntax == 'v2':
            # Keep unsupported providers external. Retain both encrypted resolvers.
            run(*migrate, 'plan', reject=True)
            compatible = copy.deepcopy(spec)
            del compatible['outputs']['hop']
            (source/'spec.json').write_text(json.dumps(compatible))
            assert json.loads(run(*migrate, 'plan'))['upstreams'] == 2
        plan = json.loads(run(*migrate, 'plan'))
        assert plan['capture'] == 'linux-core' and plan['dependencies'] == [item]
        stage = work/'migration'
        params = ('--package-manifest',root/'package.json','--out',stage,'--expected',plan['expected'])
        run(*migrate, 'prepare', '--package',root/'package-offline', *params)
        assert not (stage/'files/legacy-gateway-v2').exists()
        assert digest(stage/'files/state/lan.json') == plan['lan']
        assert str(prefix).encode() not in (stage/'files/state/lan.json').read_bytes()
        for action in ('activate', 'resume-activate'):
            run(*migrate, action, *params, reject=True)
        checked = (*migrate, 'activate-checked', *params, '--public-key',root/'public','--signature',root/'signature')
        (source/item).write_bytes(b'changed')
        run(*checked, reject=True)
        assert run(*cli, 'status') == before
        (source/item).write_bytes(data)
        run(*checked)
        current = run(*cli,'status')
        assert current != before and not (prefix/current/'legacy-gateway-v2').exists()
        assert digest(prefix/current/'core') == digest(root/'package-offline/core')
        # Exercise the supervisor's startup verification, including the v1
        # working directory. Opening the real router is reserved for QEMU.
        check = work/'verify'
        check.mkdir()
        args = SimpleNamespace(prefix=prefix, generation=before, manifest=original, port=plan['port'],
                               profile='migrate', candidate=current, expected=plan['expected'],
                               package_manifest=root/'package.json', public_key=root/'public',
                               signature=root/'signature', prepared=stage)
        code, installed, inventory = pair_service.check(args, check)
        assert code == prefix/current and inventory['lan'] == plan['lan']
        lan = installed/'lan.json'
        intact = lan.read_bytes()
        lan.write_bytes(intact+b' ')
        try:
            pair_service.check(args, check)
        except ValueError as exc:
            assert str(exc) == 'changed migration seed'
        else:
            raise AssertionError('changed LAN snapshot accepted on restart')
        lan.write_bytes(intact)
        backup = installed/'legacy'/item
        backup.write_bytes(b'changed')
        revert = (*migrate,'rollback','--candidate',current,'--candidate-manifest',stage/'manifest.json')
        run(*revert, reject=True)
        backup.write_bytes(data)
        run(*revert)
        assert run(*cli,'status') == before and (source/item).read_bytes() == data
        print('PASS', release, syntax, 'signed Linux Core policy, closed SOCKS, immutable inputs, offline rollback')


if __name__ == '__main__':
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as work:
        try:
            exercise(Path(work), *(Path(arg).resolve(strict=True) for arg in sys.argv[1:]))
            extended(Path(work), Path(sys.argv[1]).resolve(strict=True))
            providers(Path(work), Path(sys.argv[1]).resolve(strict=True))
            retained(Path(work), Path(sys.argv[1]).resolve(strict=True))
        finally:
            for base, _, _ in os.walk(work):
                os.chmod(base, 0o700)
