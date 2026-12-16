"""Foreground Linux supervisor for a checked Core/UI pair and optional dedicated gateway."""
from contextlib import contextmanager, ExitStack
import argparse
import ctypes
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading

import bundle
from lan_profile import decode, encode, require, sha
import pair_checked
import pair_gateway
import pair_v27


def check(args, root):
    selected = bundle.active(args.prefix)
    require(selected == args.candidate, 'unexpected active generation')
    signed = pair_checked.verify_release(root, args.package_manifest, args.public_key, args.signature)
    code = args.prefix / selected
    inspector = None
    if args.profile == 'migrate':
        # No predecessor process is needed on service startup, even for v1.
        require(sha(bundle.read_file(code, 'core')) == signed['core'], 'unexpected LAN executable')
        # Verify the full tree before parsing with its plugin registry.
        installed = bundle.manifest(args.prepared/'manifest.json')
        pinned = root/'candidate'
        pinned.write_bytes(encode(installed))
        bundle.verify_offline(args.prefix, selected, pinned)
        if bundle.PROVIDER_METADATA.intersection(installed):
            for path in (bundle.PROVIDER_METADATA | bundle.NET1_PATHS).intersection(installed):
                require(signed.get(path) == installed[path], 'unsigned LAN dependency')
        inspector = code/'core'
    inventory, files = pair_v27.derive(args.prefix, args.generation, args.manifest, args.port,
                                       args.profile, core=inspector)
    pair_v27.candidate_manifest(inventory, files, signed, args.prepared, args.expected)
    expected = {name: sha(data) for name, data in files.items()}
    expected.update(signed)
    manifest = root / 'pinned'
    manifest.write_bytes(encode(expected))
    bundle.verify_offline(args.prefix, selected, manifest)
    require(bundle.read_file(code, '.previous') == args.generation.encode(), 'unexpected predecessor')
    state = bundle.state_path(args.prefix, selected)
    for name, data in files.items():
        if name.startswith('state/'):
            require(bundle.read_file(state, name[6:]) == data, 'changed migration seed')
    if not inspector:
        pair_v27.check_retained(code, state, inventory)
    return code, state, inventory


def child_guard():
    # Single-threaded before fork. Close the parent-death race before exec.
    parent = os.getpid()
    prctl = ctypes.CDLL(None).prctl

    def setup():
        if prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or os.getppid() != parent:
            os._exit(125)
    return setup


def notify(message):
    address = os.environ.get('NOTIFY_SOCKET')
    if address:
        if address.startswith('@'):
            address = '\0' + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2)
            sock.sendto(message, address)


@contextmanager
def children(code, state, root, journal, secret, port, gateway, lock, editor):
    auth = root / 'admin'
    auth.write_bytes(secret.rstrip())
    config, control = state / 'local.json', root / 'core.sock'
    guard = child_guard()
    core_args = [code / 'core', '--config', config, '--control', control, '--state-dir', journal]
    ui_args = [code / 'ui', '--port', str(port), '--assets', code / 'assets',
               '--admin-file', auth, '--core-control', control]
    with ExitStack() as stack:
        if editor:
            listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            path = str(root/'rules.sock')
            listener.bind(path)
            listener.listen(4)
            listener.setblocking(False)
            ui_args.extend(['--lan-control', path])
        core, ready = stack.enter_context(pair_checked.process(root, core_args, guard))
        require(ready.startswith(b'READY '), 'no Core readiness')
        info = decode(ready[6:])
        require(info.get('runtimeReady') is True and type(info.get('revision')) is int
                and info['revision'] > 0, 'Core unavailable')
        ui, address = stack.enter_context(pair_checked.process(root, ui_args, guard))
        match = re.fullmatch(rb'http://127\.0\.0\.1:(\d+)/\n', address)
        require(match, 'unexpected UI address')
        pair_checked.ui_check(int(match[1]), secret.strip().decode(),
                              decode(config.read_bytes()), info['revision'])
        processes = {'core': core, 'ui': ui}
        if gateway:
            processes['gateway'], routing = stack.enter_context(pair_gateway.running(code, state, root, guard, gateway, lock))
        require(all(p.poll() is None for p in processes.values()), 'startup interrupted')
        def poll():
            if editor:
                rules, exe, env = routing
                rules.poll(listener, exe, env)
        yield processes, info['revision'], address.strip().decode(), poll


def serve(args, root, stop, lock):
    manage_lan = args.gateway or args.profile == 'migrate'
    if manage_lan:
        pair_gateway.private_router()
    code, state, inventory = check(args, root)
    secret, _ = pair_v27.private_copy(args.admin_file.parent, args.admin_file.name, 65)
    require(re.fullmatch(rb'[a-f0-9]{64}\n?', secret), 'expected a private admin key')
    journal = state / 'journal'
    journal.mkdir(mode=0o700, exist_ok=True)
    bundle.private_dir(journal)
    bundle.syncdir(state)
    with children(code, state, root, journal, secret, args.http_port,
                  inventory if manage_lan else None, lock, args.edit_lan) as (procs, rev, url, poll):
        require(not stop.is_set(), 'startup interrupted')
        notify(b'READY=1')
        try:
            print(json.dumps(dict(generation=args.candidate, revision=rev, url=url,
                                  **{name: p.pid for name,p in procs.items()})), flush=True)
            while not stop.wait(0.1):
                require(all(p.poll() is None for p in procs.values()), 'a managed process exited')
                poll()
        finally:
            notify(b'STOPPING=1')


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('prefix', 'manifest', 'package-manifest', 'public-key', 'signature', 'prepared', 'admin-file'):
        parser.add_argument('--' + flag, type=Path, required=True)
    for flag in ('generation', 'candidate', 'expected'):
        parser.add_argument('--' + flag, required=True)
    parser.add_argument('--port', type=int, required=True)
    modes = parser.add_mutually_exclusive_group()
    pair_v27.policy_options(modes)
    modes.add_argument('--gateway', action='store_true')
    parser.add_argument('--http-port', type=int, default=0)
    parser.add_argument('--edit-lan', action='store_true')
    args = parser.parse_args()
    require(not args.edit_lan or args.profile == 'migrate', 'LAN editing requires migration')
    require(args.http_port == 0 or 1024 <= args.http_port <= 65535, 'invalid management port')
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    with bundle.locked(args.prefix) as lock, tempfile.TemporaryDirectory(prefix='steer-run-') as name:
        serve(args, Path(name), stop, lock)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, TypeError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
        print('pair-service:', exc, file=sys.stderr)
        sys.exit(1)
