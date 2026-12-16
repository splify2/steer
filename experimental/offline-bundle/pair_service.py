"""Foreground Linux supervisor for the local Core/UI side of a checked pair.

The legacy capture service is owned separately. Only launch a pinned generation,
with a private runtime directory and an independently supplied public key.
"""
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading

import bundle
from lan_profile import decode, encode, require, sha
import pair_checked
import pair_v27


def check(args, root):
    selected = bundle.active(args.prefix)
    require(selected == args.candidate, 'unexpected active generation')
    signed = pair_checked.verify_release(root, args.package_manifest, args.public_key, args.signature)
    inventory, files = pair_v27.derive(args.prefix, args.generation, args.manifest, args.port)
    pair_v27.candidate_manifest(inventory, files, signed, args.prepared, args.expected)
    expected = {name: sha(data) for name, data in files.items()}
    expected.update(signed)
    manifest = root / 'pinned'
    manifest.write_bytes(encode(expected))
    bundle.verify_offline(args.prefix, selected, manifest)
    code = args.prefix / selected
    require(bundle.read_file(code, '.previous') == args.generation.encode(), 'unexpected predecessor')
    state = bundle.state_path(args.prefix, selected)
    for name, data in files.items():
        if name.startswith('state/'):
            require(bundle.read_file(state, name[6:]) == data, 'changed migration seed')
    return code, state


def child_guard():
    # Single-threaded before fork. Close the parent-death race before exec.
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl

    def setup():
        if prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(125)
    return setup


def serve(args, root, stop):
    code, state = check(args, root)
    secret, _ = pair_v27.private_copy(args.admin_file.parent, args.admin_file.name, 65)
    require(re.fullmatch(rb'[a-f0-9]{64}\n?', secret), 'expected a private admin key')
    auth = root / 'admin'
    auth.write_bytes(secret.rstrip())
    journal = state / 'journal'
    journal.mkdir(mode=0o700, exist_ok=True)
    bundle.private_dir(journal)
    bundle.syncdir(state)
    config, control = state / 'local.json', root / 'core.sock'
    guard = child_guard()
    core_args = [code / 'core', '--config', config, '--control', control, '--state-dir', journal]
    ui_args = [code / 'ui', '--port', str(args.http_port), '--assets', code / 'assets',
               '--admin-file', auth, '--core-control', control]
    with pair_checked.process(root, core_args, guard) as (core, ready):
        require(ready.startswith(b'READY '), 'no Core readiness')
        info = decode(ready[6:])
        require(info.get('runtimeReady') is True and type(info.get('revision')) is int
                and info['revision'] > 0, 'Core unavailable')
        with pair_checked.process(root, ui_args, guard) as (ui, address):
            match = re.fullmatch(rb'http://127\.0\.0\.1:(\d+)/\n', address)
            require(match, 'unexpected UI address')
            pair_checked.ui_check(int(match[1]), secret.strip().decode(),
                                  decode(config.read_bytes()), info['revision'])
            require(not stop.is_set() and core.poll() is None and ui.poll() is None, 'startup interrupted')
            print(json.dumps(dict(generation=args.candidate, revision=info['revision'],
                                  url=address.strip().decode(), core=core.pid, ui=ui.pid)), flush=True)
            while not stop.wait(0.1):
                require(core.poll() is None and ui.poll() is None, 'a managed process exited')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('prefix', 'manifest', 'package-manifest', 'public-key', 'signature', 'prepared', 'admin-file'):
        parser.add_argument('--' + flag, type=Path, required=True)
    for flag in ('generation', 'candidate', 'expected'):
        parser.add_argument('--' + flag, required=True)
    parser.add_argument('--port', type=int, required=True)
    parser.add_argument('--http-port', type=int, default=0)
    args = parser.parse_args()
    require(args.http_port == 0 or 1024 <= args.http_port <= 65535, 'invalid management port')
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    with bundle.locked(args.prefix), tempfile.TemporaryDirectory(prefix='steer-run-') as name:
        serve(args, Path(name), stop)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, UnicodeError, KeyError, subprocess.SubprocessError) as exc:
        print('pair-service:', exc, file=sys.stderr)
        sys.exit(1)
