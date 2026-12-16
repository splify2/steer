#!/usr/bin/env python3
"""Exercise released net1 consumers across a private Linux upgrade and rollback."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading

import net1_manager
from baseline_pins import verified_tag

TESTS = Path(__file__).resolve().parent
INSTALLER = TESTS.parent / 'experimental/offline-bundle/bundle.py'
HELPERS = ('vless', 'hysteria2', 'proxy', 'xsteer', 'warpbox')
NET = Path('plugins/net1/lib/libs2p-net.so.1')


def libraries(tag):
    series = {'v2.7.0': 2, 'v2.7.1': 3, 'v2.7.2': 2}[tag]
    return (NET, Path('libsteer-wolfssl.so.5.9.4'), Path(f'libsteer-ngtcp2.so.1.25.0-{series}'))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*args, env=None, reject=None):
    proc = subprocess.run(args, timeout=15, capture_output=True, text=True, env=env)
    if reject is not None:
        if proc.returncode == 0 or reject not in proc.stderr:
            raise RuntimeError(f'unexpected result for {args}: {proc}')
    elif proc.returncode:
        raise RuntimeError(f'{args}: {proc.stderr} {proc.stdout}')
    return proc.stdout.strip()


def helper(name):
    return Path('plugins') / name / 'bin' / name


def prepare(root, core, runtime, old, libraries):
    root.mkdir()
    run('strip', '--strip-unneeded', '-o', root / 'core', core)
    for rel in (*libraries, *map(helper, HELPERS)):
        dest = root / 'legacy' / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        source = runtime if rel in libraries else old
        # A2 stores its net1 DSO beside the other libraries.
        shutil.copyfile(source / (rel.name if source == old and rel == NET else rel), dest)
    return {p.relative_to(root).as_posix(): digest(p) for p in root.rglob('*') if p.is_file()}


def check(generation, expected, spec, old, libraries):
    for name, sha in expected.items():
        path = generation / name
        executable = name == 'core' or '/bin/' in name
        if digest(path) != sha or path.stat().st_mode & 0o777 != (0o500 if executable else 0o400):
            raise RuntimeError(f'mode or content changed: {name}')
    legacy = generation / 'legacy'
    env = {'LD_LIBRARY_PATH': str(legacy), 'LD_BIND_NOW': '1', 'LC_ALL': 'C'}
    for name in HELPERS:
        binary = legacy / helper(name)
        if digest(binary) != digest(old / helper(name)):
            raise RuntimeError(f'not an original v2.7 binary: {name}')
        if '[$ORIGIN/../../net1/lib]' not in run('readelf', '-d', binary):
            raise RuntimeError(f'wrong RUNPATH: {name}')
        resolved = {}
        for line in run('ldd', binary, env=env).splitlines():
            if ' => ' in line:
                key, value = line.strip().split(' => ', 1)
                resolved[key] = Path(value.rsplit(' (', 1)[0]).resolve()
        for lib in libraries:
            if resolved.get(lib.name) != legacy / lib:
                raise RuntimeError(f'{name}: wrong {lib.name} from {resolved}')
        if 'подходит' not in run(binary, env=dict(env, STEER_LIB_PROBE='1')):
            raise RuntimeError(f'net1 probe failed: {name}')
    response = run(legacy / helper('proxy'), 'proxy-probe', spec, '--node', '0',
                   '--timeout', '3', env=env)
    if json.loads(response)['results'][0]['ok'] is not True:
        raise RuntimeError(response)
    return sum((generation / name).stat().st_size for name in expected)


def exercise(root, args, spec):
    archive = args.baseline / 'rollback.tar'
    tag = verified_tag(args.baseline)
    released, current_libs = libraries(tag), libraries('v2.7.2')
    with tarfile.open(archive) as tf:
        tf.extractall(root / 'v27', filter='data')
    prefix = root / 'prefix'
    prefix.mkdir(mode=0o700)
    cli = (sys.executable, INSTALLER, '--prefix', prefix)
    manifest = root / 'trusted.json'
    old = root / 'v27/shared'
    first, second = root / 'a', root / 'b'
    a = prepare(first, root / 'v27/core/steerd', old, old, released)
    b = prepare(second, args.nano, args.runtime, old, current_libs)
    manifest.write_text(json.dumps(a))
    previous = run(*cli, 'install', first, '--manifest', manifest)
    active = prefix / 'active'
    size_a = check(active.resolve(), a, spec, old, released)
    # Even a trusted but incomplete manifest must not select a partial runtime.
    partial = b.copy()
    del partial['legacy/' + str(NET)]
    manifest.write_text(json.dumps(partial))
    run(*cli, 'install', second, '--manifest', manifest, reject='incomplete or mixed v2.7')
    if run(*cli, 'status') != previous:
        raise RuntimeError('partial update became active')
    manifest.write_text(json.dumps(b))
    stage = root / 'manager'
    net1_manager.select(stage, args.runtime, old, args.s2p.resolve(), HELPERS, tag)
    update = (*cli, 'install', second, '--manifest', manifest, '--net1-stage', stage)
    run(*update, reject='exactly one external net1')
    (second / 'legacy' / NET).unlink()
    state = stage / 'etc/state.json'
    original = state.read_bytes()
    unsigned = json.loads(original)
    unsigned['plugins']['net1']['unsigned'] = True
    state.write_text(json.dumps(unsigned))
    run(*update, reject='inconsistent signed manager selection')
    state.write_bytes(original)
    selected = stage / NET
    contents = selected.read_bytes()
    selected.write_bytes(b'broken')
    run(*update, reject='SHA256 mismatch')
    selected.write_bytes(contents)
    if run(*cli, 'status') != previous:
        raise RuntimeError('invalid manager selection became active')
    current = run(*update)
    shutil.rmtree(stage)
    if current == previous:
        raise RuntimeError('no generation change')
    size_b = check(active.resolve(), b, spec, old, current_libs)
    saved = prefix / previous
    idle = run(sys.executable, TESTS / 'managed-profile-idle-baseline.py',
               '--legacy-steerd', saved / 'core', '--managed-core', active.resolve() / 'core')
    # Force damage in this disposable prefix, then restore exactly the same bytes.
    lib = saved / 'legacy' / NET
    contents = lib.read_bytes()
    lib.chmod(0o600)
    lib.write_bytes(b'broken')
    run(*cli, 'rollback', reject='previous generation SHA256 mismatch')
    if run(*cli, 'status') != current:
        raise RuntimeError('damaged rollback became active')
    lib.write_bytes(contents)
    lib.chmod(0o400)
    if run(*cli, 'rollback') != previous or check(active.resolve(), a, spec, old, released) != size_a:
        raise RuntimeError('failed offline rollback')
    print(json.dumps({'v27_bytes': size_a, 'nano_bytes': size_b, 'idle': json.loads(idle)}))
    print('net1: 5 released helpers, 3 generations checked, offline rollback passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ('baseline', 'runtime', 'nano', 's2p'):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    fake = runpy.run_path(str(TESTS / 'fake-socks.py'))
    with tempfile.TemporaryDirectory() as td, fake['Server'](('127.0.0.1', 0), fake['H']) as srv:
        root = Path(td)
        spec = root / 'socks.txt'
        spec.write_text(f'socks5://localhost:{srv.server_address[1]}#local\n')
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            exercise(root, args, spec)
        finally:
            srv.shutdown()
            for path, _, _ in os.walk(root):
                os.chmod(path, 0o700)


if __name__ == '__main__':
    main()
