#!/usr/bin/env python3
"""Offline, private-prefix software bundle switcher; not a service installer."""
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import sys
import tempfile

MAX_FILE = 128 * 1024 * 1024
MAX_FILES = 1024

# Optional, complete v2.7.x net1 runtime. Leave the released helpers' RUNPATH
# intact. The caller supplies the library directory only to a legacy process.
NET1_HELPERS = frozenset(f'legacy/plugins/{name}/bin/{name}'
                         for name in ('hysteria2', 'proxy', 'vless', 'warpbox', 'xsteer'))
NET1_LIBRARY = 'legacy/plugins/net1/lib/libs2p-net.so.1'
NET1_FILES = NET1_HELPERS | {
    NET1_LIBRARY,
    'legacy/libsteer-ngtcp2.so.1.25.0-2',
    'legacy/libsteer-wolfssl.so.5.9.4',
}
NET1_271 = frozenset(name.replace('1.25.0-2', '1.25.0-3') for name in NET1_FILES)
# 2.7.2 вернула серию ngtcp2 1.25.0-2: набор файлов тот же, что у 2.7.0, ось steer-crypto 2.3.
NET1_BY_RELEASE = {'2.7.0': NET1_FILES, '2.7.1': NET1_271, '2.7.2': NET1_FILES}
NET1_PATHS = NET1_FILES | NET1_271
# Only these declarative kinds may be enabled in the paired LAN profile.
TUNNELS = {'proxy': ('socks', 'http', 'shadowsocks', 'trojan', 'vmess'),
           'vless': ('vless',), 'hysteria2': ('hysteria2',)}
PROVIDER_METADATA = {'legacy/plugins/net1/plugin.json'}
for provider, kinds in TUNNELS.items():
    PROVIDER_METADATA.add(f'legacy/plugins/{provider}/plugin.json')
    PROVIDER_METADATA.update(f'legacy/plugins/{provider}/kinds/{kind}.schema.json' for kind in kinds)

EXECUTABLES = NET1_HELPERS | {'core', 'ui', 'legacy-gateway-v2'}


def fail(message):
    raise ValueError(message)


def syncdir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def private_dir(path):
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        fail('prefix must be an existing private directory owned by the caller')
    if path.resolve() != path:
        fail('prefix must not contain symlinks or ..')


def read_file(root, name):
    # Each directory component is opened without following symlinks.
    parts = name.split('/')
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        f = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            st = os.fstat(f)
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE:
                fail('artifact is not a bounded regular file: ' + name)
            with os.fdopen(f, 'rb', closefd=False) as stream:
                data = stream.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                fail('artifact too large: ' + name)
            return data
        finally:
            os.close(f)
    finally:
        os.close(fd)


def manifest(path):
    raw = path.read_bytes()
    if len(raw) > 256 * 1024:
        fail('manifest too large')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                fail('duplicate manifest key')
            result[key] = value
        return result
    obj = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(obj, dict) or not 1 <= len(obj) <= MAX_FILES:
        fail('manifest must be a bounded path-to-sha256 object')
    for name, digest in obj.items():
        p = PurePosixPath(name)
        if (not name or p.is_absolute() or str(p) != name or
                any(x in ('.', '..') for x in name.split('/')) or
                not (name in EXECUTABLES or name in NET1_PATHS or name in PROVIDER_METADATA or name.startswith('assets/') or
                     name.startswith('state/')) or
                not isinstance(digest, str) or not re.fullmatch('[0-9a-f]{64}', digest)):
            fail('invalid manifest entry: ' + name)
    if 'core' not in obj:
        fail('manifest requires core')
    runtime = NET1_PATHS.intersection(obj)
    if runtime and runtime not in NET1_BY_RELEASE.values():
        fail('incomplete or mixed v2.7 net1 runtime')
    metadata = PROVIDER_METADATA.intersection(obj)
    if metadata and (not runtime or metadata != PROVIDER_METADATA):
        fail('incomplete external providers')
    has_ui = 'ui' in obj or any(name.startswith('assets/') for name in obj)
    if has_ui and not {'ui', 'assets/index.html'} <= obj.keys():
        fail('UI bundles require ui and assets/index.html')
    state_files = {name for name in obj if name.startswith('state/')}
    if state_files and 'state/FORMAT' not in state_files:
        fail('state bundle requires state/FORMAT')
    return obj


def active(prefix):
    link = prefix / 'active'
    if not link.is_symlink():
        if link.exists():
            fail('active is not a managed symlink')
        return None
    target = os.readlink(link)
    if not re.fullmatch(r'generations/[a-z0-9_-]+', target):
        fail('invalid active pointer')
    gen = prefix / target
    if gen.is_symlink() or not gen.is_dir():
        fail('active generation is missing or invalid')
    return target


def require_released(prefix):
    current = active(prefix)
    if current and os.path.lexists(prefix/'states'/Path(current).name/'lan-owner.json'):
        fail('recover and stop the LAN owner before changing generations')


def switch(prefix, target):
    require_released(prefix)
    # A unique temporary link cannot overwrite unrelated files.
    temp = prefix / ('.switch-' + os.urandom(12).hex())
    os.symlink(target, temp)
    try:
        os.replace(temp, prefix / 'active')
        syncdir(prefix)
    finally:
        if temp.is_symlink():
            temp.unlink()


def state_path(prefix, target):
    generation = prefix / target
    fmt = read_file(generation, '.state-format').decode('ascii')
    if not fmt:
        fail('generation has no paired state')
    name = target.split('/', 1)[1]
    states = prefix / 'states'
    if states.is_symlink() or not states.is_dir():
        fail('paired state directory is missing')
    private_dir(states)
    state = states / name
    if state.is_symlink() or not state.is_dir():
        fail('paired state snapshot is missing')
    private_dir(state)
    if read_file(state, 'FORMAT').decode('ascii') != fmt:
        fail('paired state format mismatch')
    return state


def copy_state(prefix, generation_name, expected, bundle):
    entries = {name: digest for name, digest in expected.items() if name.startswith('state/')}
    if not entries:
        return ''
    state_root = prefix / 'states'
    state_root.mkdir(mode=0o700, exist_ok=True)
    private_dir(state_root)
    target = state_root / generation_name
    target.mkdir(mode=0o700)
    try:
        for name, digest in sorted(entries.items()):
            data = read_file(bundle, name)
            if hashlib.sha256(data).hexdigest() != digest:
                fail('SHA256 mismatch: ' + name)
            relative = name[len('state/'):]
            dest = target / relative
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with dest.open('xb') as f:
                f.write(data)
                f.flush()
                os.fchmod(f.fileno(), 0o400 if relative == 'FORMAT' else 0o600)
                os.fsync(f.fileno())
        for root, dirs, files in os.walk(target, topdown=False):
            os.chmod(root, 0o700)
            syncdir(root)
        syncdir(state_root)
        fmt = read_file(target, 'FORMAT').decode('ascii')
        if not re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,63}\n?', fmt):
            fail('invalid state format identifier')
        return fmt
    except BaseException:
        for root, dirs, files in os.walk(target):
            os.chmod(root, 0o700)
        shutil.rmtree(target)
        raise


def manager_library(stage):
    """Snapshot an offline manager result. The manifest independently pins the DSO."""
    private_dir(stage)

    def packages():
        data = json.loads(read_file(stage, 'etc/state.json'))
        if not isinstance(data, dict) or data.get('schema') != 1 or not isinstance(data.get('plugins'), dict):
            fail('invalid manager state')
        return data['plugins']

    before = packages()
    for name in ('nano-net1', 'net1'):
        entry = before.get(name)
        meta = json.loads(read_file(stage, f'plugins/{name}/plugin.json'))
        # pmstate.c writes the optional unsigned flag only when it is true.
        if (not isinstance(entry, dict) or entry.get('state') != 'enabled'
                or entry.get('from') != 'seed' or entry.get('unsigned', False) is not False
                or entry.get('enabled') is not True or not isinstance(meta, dict) or meta.get('id') != name
                or not entry.get('version') or meta.get('version') != entry['version']):
            fail('inconsistent signed manager selection: ' + name)
    data = read_file(stage, 'plugins/net1/lib/libs2p-net.so.1')
    if before != packages():
        fail('manager state changed during import')
    return data


def verify_offline(prefix, generation, manifest_path):
    """Match a stopped generation against the operator's external manifest."""
    if not re.fullmatch(r'generations/[a-z0-9_-]+', generation):
        fail('invalid generation')
    private_dir(prefix / 'generations')
    root = prefix / generation
    private_dir(root)
    expected = manifest(manifest_path)
    code = {name for name in expected if not name.startswith('state/')}
    code.update(('.manifest', '.previous', '.state-format'))
    for base, dirs, names in os.walk(root):
        if any((Path(base) / child).is_symlink() for child in dirs):
            fail('unexpected generation link')
        for child in names:
            rel = (Path(base) / child).relative_to(root).as_posix()
            if rel not in code:
                fail('unexpected generation file')
            code.remove(rel)
    if code:
        fail('missing generation file')
    if read_file(root, '.manifest') != json.dumps(expected, sort_keys=True).encode():
        fail('generation differs from supplied manifest')
    if any(n.startswith('state/') for n in expected):
        # State is writable after install. Only the format marker is immutable.
        state = state_path(prefix, generation)
        if hashlib.sha256(read_file(state, 'FORMAT')).hexdigest() != expected['state/FORMAT']:
            fail('wrong state format')
    elif read_file(root, '.state-format'):
        fail('unexpected state')
    for name, digest in expected.items():
        if name.startswith('state/'):
            continue
        path = root / name
        data = read_file(root, name)
        meta = path.lstat()
        mode = 0o500 if name in EXECUTABLES else 0o400
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != os.geteuid() or
                meta.st_nlink != 1 or stat.S_IMODE(meta.st_mode) != mode or
                hashlib.sha256(data).hexdigest() != digest):
            fail('artifact changed: ' + name)


def remove(prefix, generation, manifest_path):
    """Remove only the verified selection. Retain the generation and paired data."""
    if active(prefix) != generation:
        fail('stale selection')
    verify_offline(prefix, generation, manifest_path)
    require_released(prefix)
    (prefix / 'active').unlink()
    syncdir(prefix)


def restore(prefix, generation, manifest_path):
    if active(prefix):
        fail('an active generation already exists')
    verify_offline(prefix, generation, manifest_path)
    switch(prefix, generation)


def install(prefix, bundle, manifest_path, net1_stage=None, *, before_switch=None):
    expected = manifest(manifest_path)
    if bundle.is_symlink() or not bundle.is_dir():
        fail('bundle must be a directory, not a symlink')
    found = set()
    for root, dirs, files in os.walk(bundle, followlinks=False):
        for name in dirs:
            if (Path(root) / name).is_symlink():
                fail('bundle contains a symlink')
        for name in files:
            found.add((Path(root) / name).relative_to(bundle).as_posix())
            if len(found) > MAX_FILES:
                fail('too many bundle files')
    net_data = None
    if net1_stage is not None:
        if NET1_LIBRARY in found or NET1_LIBRARY not in expected:
            fail('manager requires exactly one external net1 library in the manifest')
        net_data = manager_library(net1_stage.absolute())
        found.add(NET1_LIBRARY)
    if found != set(expected):
        fail('bundle files differ from manifest')
    previous = active(prefix)
    gens = prefix / 'generations'
    gens.mkdir(mode=0o700, exist_ok=True)
    private_dir(gens)
    stage = Path(tempfile.mkdtemp(prefix='stage-', dir=gens))
    state_created = False
    try:
        state_format = copy_state(prefix, stage.name, expected, bundle)
        state_created = bool(state_format)
        if state_created:
            syncdir(prefix)
        for name, digest in sorted(expected.items()):
            if name.startswith('state/'):
                continue
            data = net_data if net_data is not None and name == NET1_LIBRARY else read_file(bundle, name)
            if hashlib.sha256(data).hexdigest() != digest:
                fail('SHA256 mismatch: ' + name)
            dest = stage / name
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with dest.open('xb') as f:
                f.write(data)
                f.flush()
                os.fchmod(f.fileno(), 0o500 if name in EXECUTABLES else 0o400)
                os.fsync(f.fileno())
        meta = stage / '.previous'
        with meta.open('x') as f:
            f.write(previous or '')
            f.flush()
            os.fchmod(f.fileno(), 0o400)
            os.fsync(f.fileno())
        state_meta = stage / '.state-format'
        with state_meta.open('x') as f:
            f.write(state_format)
            f.flush()
            os.fchmod(f.fileno(), 0o400)
            os.fsync(f.fileno())
        with (stage / '.manifest').open('x') as f:
            json.dump(expected, f, sort_keys=True)
            f.flush()
            os.fchmod(f.fileno(), 0o400)
            os.fsync(f.fileno())
        # Flush directory entries before publishing the sole selection pointer.
        for root, dirs, files in os.walk(stage, topdown=False):
            os.chmod(root, 0o500)
            syncdir(root)
        syncdir(gens)
        if before_switch is not None:
            before_switch(stage, prefix / 'states' / stage.name)
        switch(prefix, 'generations/' + stage.name)
    except BaseException:
        # Never remove a generation after it has become active.
        if active(prefix) != 'generations/' + stage.name:
            for root, dirs, files in os.walk(stage):
                os.chmod(root, 0o700)
            shutil.rmtree(stage)
            if state_created:
                state = prefix / 'states' / stage.name
                for root, dirs, files in os.walk(state):
                    os.chmod(root, 0o700)
                shutil.rmtree(state)
        raise


@contextmanager
def locked(prefix):
    private_dir(prefix)
    lock = os.open(prefix / '.bundle.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(lock).st_mode):
            fail('invalid lock file')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield lock
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', required=True, help='existing absolute private directory')
    sub = parser.add_subparsers(dest='command', required=True)
    inst = sub.add_parser('install', help='verify and select a local bundle')
    inst.add_argument('bundle', type=Path)
    inst.add_argument('--net1-stage', type=Path, help='private SDK tree with etc/state.json and plugins/')
    inst.add_argument('--manifest', required=True, type=Path, help='operator-trusted SHA256 JSON manifest')
    for action in ('remove', 'restore'):
        exact = sub.add_parser(action, help='change a stopped selection, preserving software and data')
        exact.add_argument('--generation', required=True)
        exact.add_argument('--manifest', required=True, type=Path)
    sub.add_parser('status')
    sub.add_parser('rollback')
    sub.add_parser('state-dir')
    args = parser.parse_args()
    prefix = Path(args.prefix)
    if not args.prefix or not prefix.is_absolute() or str(prefix) != args.prefix or prefix == Path('/'):
        fail('prefix must be an explicit absolute non-root path')
    with locked(prefix):
        if args.command == 'install':
            install(prefix, args.bundle, args.manifest, args.net1_stage)
        elif args.command == 'remove':
            remove(prefix, args.generation, args.manifest)
        elif args.command == 'restore':
            restore(prefix, args.generation, args.manifest)
        elif args.command == 'rollback':
            current = active(prefix)
            if not current:
                fail('no active generation')
            previous = read_file(prefix / current, '.previous').decode()
            if not re.fullmatch(r'generations/[a-z0-9_-]+', previous):
                fail('no previous generation')
            path = prefix / previous
            if path.is_symlink() or not path.is_dir():
                fail('previous generation unavailable')
            expected = manifest(path / '.manifest')
            for name, digest in expected.items():
                if name.startswith('state/'):
                    continue
                if hashlib.sha256(read_file(path, name)).hexdigest() != digest:
                    fail('previous generation SHA256 mismatch: ' + name)
            try:
                state_format = read_file(path, '.state-format')
            except FileNotFoundError:
                state_format = None
            has_paired_state = any(name.startswith('state/') for name in expected)
            if state_format is None:
                if has_paired_state:
                    fail('paired previous generation has no state-format marker')
                # Pre-state-format installers had software-only manifests.
                # Their rollback remains valid, but a manifest that declares
                # paired state must never be admitted without its marker.
            elif state_format:
                state_path(prefix, previous)
            elif has_paired_state:
                fail('paired previous generation has an empty state-format marker')
            switch(prefix, previous)
        elif args.command == 'state-dir':
            current = active(prefix)
            if not current:
                fail('no active generation')
            print(state_path(prefix, current))
            return
        print(active(prefix) or 'none')


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, UnicodeError) as exc:
        print('offline-bundle:', exc, file=sys.stderr)
        sys.exit(1)
