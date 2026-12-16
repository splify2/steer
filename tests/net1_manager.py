"""Use the C manager and SDK in a private, disposable offline package tree."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess


def select(work, runtime, old, s2p, helpers, tag):
    """The trusted bundle manifest independently pins the selected DSO bytes."""
    work.mkdir(mode=0o700)
    runtime = runtime.resolve()
    keys = work / 'keys'
    installed = work / 'plugins'
    etc = work / 'etc'
    seed = work / 'seed'
    dist = work / 'dist'
    for name in ('keys/index', 'keys/protocols', 'etc/repos.d', 'plugins', 'tmp', 'run'):
        (work / name).mkdir(parents=True)
    env = dict(PATH=os.environ['PATH'], LD_LIBRARY_PATH=str(runtime),
               STEER_PLUGIN_DIR=str(installed), STEER_PLUGIN_ETC=str(etc),
               STEER_PLUGIN_KEYS=str(keys), STEER_PLUGIN_SEED=str(seed),
               STEER_PLUGIN_RUN=str(work / 'run'), STEER_PLUGIN_TMP=str(work / 'tmp'),
               STEER_PLUGIN_KEEPD=str(work / 'keep'), STEER_PLUGIN_SYSROOT=str(work / 'sys'),
               STEER_SOCKET=str(work / 'none.sock'), STEER_PLUGIN_SPEC=str(work / 'none.yaml'),
               STEER_PLUGIN_ARCH='x86_64', STEER_PLUGIN_AUTO='0', STEER_PLUGIN_HOST_API='',
               STEER_PLUGIN_SPLIFY2='', STEER_PLUGIN_PANEL_DIR=str(work / 'panel'),
               STEER_PLUGIN_PKG='/bin/false')
    (etc / 'repos.d/splify2.json').write_text(json.dumps({
        'id': 'splify2', 'url': 'http://127.0.0.1:1/', 'official': True, 'priority': 0, 'keys': []}))

    def invoke(*args, fail=False):
        result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=30)
        if result.returncode != int(fail):
            raise RuntimeError(f'{args}: {result.returncode} {result.stdout} {result.stderr}')
        return result.stdout

    for role in ('index', 'protocols'):
        invoke(s2p, 'keygen', '-o', work / role)
        shutil.copy(work / (role + '.pub'), keys / role)
    meta = work / 'meta.json'
    meta.write_text(json.dumps({'plugins': {p: {'key_role': 'protocols'} for p in ('nano-net1', 'net1')}}))
    package_dir = Path(__file__).resolve().parents[1] / 'experimental/offline-bundle/nano-net1'
    dependency = json.loads((package_dir / 'plugin.json').read_bytes())['requires']['plugins']['net1']
    if dependency != '^1.17.0':
        raise RuntimeError(f'unexpected candidate dependency: {dependency}')
    released = {'v2.7.0': '^1.15.0', 'v2.7.1': '^1.17.0', 'v2.7.2': '^1.18.0'}[tag]
    for helper in helpers:
        release = json.loads((old / 'plugins' / helper / 'plugin.json').read_bytes())
        if release['requires']['plugins']['net1'] != released:
            raise RuntimeError(f'{helper}: package range differs from {released}')

    def package(name, version=None, requirement=None):
        stage = work / (name + (version or ''))
        shutil.copytree(runtime / 'plugins/net1' if name == 'net1' else package_dir, stage)
        path = stage / 'plugin.json'
        data = json.loads(path.read_bytes())
        if version:
            data['version'] = version
        if requirement:
            data['requires']['plugins']['net1'] = requirement
        path.write_text(json.dumps(data))
        invoke(s2p, 'build', stage, '--arch', 'all' if name == 'nano-net1' else 'x86_64',
               '--key', work / 'protocols.sec', '-o', dist)

    # Synthetic lower version, identical ABI. Only the package range can reject it.
    package('net1', '1.16.0')
    package('net1')
    package('nano-net1')
    invoke(s2p, 'index', dist, '-o', seed, '--repo', 'splify2', '--meta', meta,
           '--pub', work / 'protocols.pub', '--key', work / 'index.sec', '--mirror', 'https://127.0.0.1:1/')
    manager = (runtime / 'steerd', 'plugin')
    info = json.loads(invoke(*manager, 'ensure', 'nano-net1', '--json'))
    choices = [(p['id'], p['version'], p['from']) for p in info['installed']]
    current = json.loads((runtime / 'plugins/net1/plugin.json').read_bytes())['version']
    if choices != [('net1', current, 'seed'), ('nano-net1', '0.1.0', 'seed')]:
        raise RuntimeError(f'wrong dependency selection: {info}')
    state = etc / 'state.json'

    def snapshot():
        return (state.read_bytes(), {p.relative_to(installed): hashlib.sha256(p.read_bytes()).digest()
                                     for p in installed.rglob('*') if p.is_file()})

    before = snapshot()
    major, minor = map(int, current.split('.')[:2])
    future = f'^{major}.{minor + 1}.0'
    package('nano-net1', '0.2.0', future)
    error = json.loads(invoke(*manager, 'install', '--file', dist / 'nano-net1-0.2.0-all.s2p',
                              '--json', fail=True))
    if (error.get('code') != 'plugin.needs_plugin' or error['args']['dep'] != 'net1'
            or error['args']['range'] != future or before != snapshot()):
        raise RuntimeError(f'incompatible update changed manager state or unexpected rejection: {error}')
    print(f's2p: signed seed selected net1 {current}, rejected {future} without changes')
