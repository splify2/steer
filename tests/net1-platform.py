#!/usr/bin/env python3
"""Compare host and emulated Linux packages without installing or registering binfmt."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading

TESTS = Path(__file__).resolve().parent
PROVIDER = TESTS.parent / 'experimental/provider'
HELPERS = ('vless', 'hysteria2', 'proxy', 'xsteer', 'warpbox')
NET = Path('plugins/net1/lib/libs2p-net.so.1')
LIBS = (NET, Path('libsteer-wolfssl.so.5.9.4'), Path('libsteer-ngtcp2.so.1.25.0-2'))


def run(cmd, **kwargs):
    try:
        return subprocess.run(cmd, check=True, timeout=90, **kwargs)
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f'{cmd}: {e.stdout} {e.stderr}') from e


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', choices=['x86_64-linux-musl', 'aarch64-linux-musl', 'aarch64-linux-gnu'])
    parser.add_argument('build', type=Path, help='v27/steerd, legacy/, shared/ and steer-nano for this target')
    parser.add_argument('loader', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--sysroot', type=Path)
    args = parser.parse_args()
    arm = args.target.startswith('aarch64')
    if arm != bool(args.qemu) or (args.target.endswith('gnu') and not args.sysroot):
        parser.error('use --qemu for AArch64 and --sysroot for glibc')
    runner = [str(args.qemu.resolve())] if args.qemu else []
    if args.sysroot:
        runner.extend(('-L', str(args.sysroot.resolve())))
    root = args.build.resolve()
    nano = root / 'steer-nano'
    steerd = root / 'v27/steerd'
    old = root / 'legacy'
    candidate = root / 'shared'
    installer = PROVIDER.parent / 'offline-bundle/bundle.py'
    fake = runpy.run_path(str(TESTS / 'fake-socks.py'))
    with tempfile.TemporaryDirectory() as td, fake['Server'](('127.0.0.1', 0), fake['H']) as srv:
        base = Path(td)
        prefix = base / 'prefix'
        prefix.mkdir(mode=0o700)
        cli = [sys.executable, installer, '--prefix', prefix]
        spec = base / 'socks.txt'
        spec.write_text(f'socks5://localhost:{srv.server_address[1]}#local\n')
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def select(name, core, runtime):
            pkg = base / name
            pkg.mkdir()
            shutil.copyfile(core, pkg / 'core')
            for path in (*LIBS, *(Path('plugins') / h / 'bin' / h for h in HELPERS)):
                dest = pkg / 'legacy' / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile((runtime if path in LIBS else old) / path, dest)
            manifest = base / (name + '.json')
            manifest.write_text(json.dumps({p.relative_to(pkg).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                                            for p in pkg.rglob('*') if p.is_file()}))
            run([*cli, 'install', pkg, '--manifest', manifest])
            return (prefix / 'active').resolve()

        def check(active, legacy=False):
            if legacy:
                out = run([*runner, active / 'core', 'version'], text=True, capture_output=True)
                if 'steer 2.7.0 ' not in out.stdout:
                    raise RuntimeError(f'unexpected legacy core: {out}')
            lib = active / 'legacy'
            env = dict(PATH=os.environ['PATH'], STEER_LIB_PROBE='1', LD_BIND_NOW='1')
            loader = [*runner, args.loader.resolve(), '--library-path', lib]
            for name in HELPERS:
                rel = Path('plugins') / name / 'bin' / name
                if (lib / rel).read_bytes() != (old / rel).read_bytes():
                    raise RuntimeError(f'{name} was replaced')
                out = run([*loader, lib / rel], env=env, text=True, capture_output=True)
                if 'подходит' not in out.stdout:
                    raise RuntimeError(f'wrong net1 for {name}: {out}')
            del env['STEER_LIB_PROBE']
            out = run([*loader, lib / 'plugins/proxy/bin/proxy', 'proxy-probe', spec,
                       '--node', '0', '--timeout', '5'], env=env, capture_output=True)
            if not json.loads(out.stdout)['results'][0]['ok']:
                raise RuntimeError(f'{args.target}: proxy probe failed')

        try:
            previous = select('base', steerd, old)
            check(previous, legacy=True)
            current = select('nano', nano, candidate)
            check(current)
            wrapper = base / 'run'
            wrapper.write_text('#!/bin/sh\nexec ' + shlex.join([*runner, str(current / 'core')]) + ' "$@"\n')
            wrapper.chmod(0o700)
            for test in ('prototype_test.py', 'prototype_persistence_test.py'):
                run([sys.executable, '-B', PROVIDER / test, wrapper])
            run([*cli, 'rollback'])
            if (prefix / 'active').resolve() != previous:
                raise RuntimeError('failed offline rollback')
            check(previous, legacy=True)
            print(args.target, 'PASS: Nano, persistence, five 2.7 helpers, proxy traffic, offline rollback')
        finally:
            srv.shutdown()
            for path, _, _ in os.walk(prefix):
                os.chmod(path, 0o700)


if __name__ == '__main__':
    main()
