"""Plan a stopped v2.7.0 gateway and an opt-in local v3 management profile.

Keep the gateway, LAN capture and source document together. Only mirror complete
direct/block policies to the separate explicit SOCKS entry. Never start daemons.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

import bundle
from lan_profile import decode, encode, require, sha

OLD = b'steer-legacy-v2.7.0\n'
PAIR = b'steer-linux-paired-v27-v3\n'


def project(policy, port):
    require(type(port) is int and 1024 <= port <= 65535, 'explicit local port required')
    require(type(policy) is dict and policy.keys() == {'version', 'lan', 'outputs', 'rules'}
            and policy['version'] == 2 and policy['lan'] == {'devices': ['br-lan']},
            'unsupported gateway profile')
    outputs = policy['outputs']
    require(type(outputs) is dict and 1 <= len(outputs) <= 16, 'unsupported outputs')
    def identifier(name):
        require(type(name) is str and re.fullmatch('[a-z][a-z0-9_-]{0,30}', name), 'unsupported ID')
        return name
    out = {}
    for name, value in outputs.items():
        require(value in ({'kind': 'block'}, {'kind': 'direct'}), 'unsupported output policy')
        out[identifier(name)] = {'type': value['kind']}
    require(type(policy['rules']) is list and 1 <= len(policy['rules']) <= 16, 'unsupported rules')
    rules, seen = [], set()
    for item in policy['rules']:
        require(type(item) is dict and {'name', 'out', 'to'} <= item.keys() <=
                {'name', 'out', 'to', 'enabled'} and item['to'] == 'all' and
                type(item['out']) is str and item['out'] in out and
                type(item.get('enabled', True)) is bool, 'unsupported match')
        name = identifier(item['name'])
        require(name not in seen, 'duplicate rule')
        seen.add(name)
        rules.append({'name': name, 'enabled': item.get('enabled', True), 'match': {},
                      'action': 'route', 'outbound': item['out']})
    default = next((r['outbound'] for r in rules if r['enabled']), None)
    require(default, 'requires an enabled final route')
    return {'version': 3,
            'plugin_remotes': {'linked': {'url': 'https://github.com/splify2/steer-protocols',
                                           'trust': 'steer-linked-prototype-v1'}},
            'plugins': {'proxy': {'remote': 'linked', 'package': 'steer-protocols', 'version': '0.0.0'}},
            'inbounds': {'local': {'plugin': 'socks:proxy', 'flow': ['stream'], 'options': {},
                                   'listen': {'address': '127.0.0.1', 'port': port}}},
            'outbounds': out, 'routing': {'default': default, 'rules': rules}}


def snapshot(prefix, current, manifest_path):
    bundle.verify_offline(prefix, current, manifest_path)
    expected = bundle.manifest(manifest_path)
    require(set(expected) == {'core', 'state/FORMAT', 'state/spec.json'}, 'requires standalone v2.7')
    state = bundle.state_path(prefix, current)
    require({p.name for p in state.iterdir()} == {'FORMAT', 'spec.json'} and
            bundle.read_file(state, 'FORMAT') == OLD, 'unsupported gateway state')
    generation = prefix / current
    gateway = generation / 'core'
    raw = bundle.read_file(state, 'spec.json')
    spec = (state / 'spec.json').lstat()
    require(stat.S_ISREG(spec.st_mode) and spec.st_uid == os.geteuid() and
            spec.st_nlink == 1 and stat.S_IMODE(spec.st_mode) == 0o600 and len(raw) <= 65536,
            'expected a small private single-link spec')
    inventory = {'generation': current, 'gateway': expected['core'], 'spec': sha(raw),
                 'uid': spec.st_uid, 'gid': spec.st_gid, 'mode': stat.S_IMODE(spec.st_mode)}
    return gateway, raw, inventory


def plan(prefix, current, manifest_path, port):
    require(bundle.active(prefix) == current, 'stale gateway generation')
    return derive(prefix, current, manifest_path, port)


def derive(prefix, current, manifest_path, port):
    gateway, raw, inventory = snapshot(prefix, current, manifest_path)
    source = decode(raw)
    project(source, port)  # Reject any external paths or extra policy before invoking the gateway.
    with tempfile.TemporaryDirectory() as td:
        def run(*cmd):
            result = subprocess.run([gateway, *cmd], input=raw, timeout=10,
                                    cwd=td, env={'PATH': ''}, capture_output=True)
            require(result.returncode == 0, 'gateway rejected the document')
            return decode(result.stdout)
        require(run('version', '--json')['core'] == '2.7.0', 'gateway version mismatch')
        effective = run('spec', 'convert', '--json', '--spec', '-')
        require(effective == source, 'gateway changed source semantics')
    local = encode(project(effective, port))
    inventory.update({'local': sha(local), 'listen': '127.0.0.1', 'port': port,
                      'rules': len(effective['rules']), 'capture': 'retain-v2.7'})
    return inventory, {'legacy-gateway-v2': gateway.read_bytes(), 'state/FORMAT': PAIR,
                       'state/legacy/spec.json': raw, 'state/local.json': local,
                       'state/inventory.json': encode(inventory)}


def prepare(prefix, generation, manifest_path, port, package, signed, out, expected):
    inventory, files = plan(prefix, generation, manifest_path, port)
    require(sha(encode(inventory)) == expected, 'gateway changed after planning')
    require(all(p in ('core', 'ui') or p.startswith('assets/') for p in signed)
            and {'core', 'ui', 'assets/index.html'} <= signed.keys(), 'requires Core and UI only')
    for name, digest in signed.items():
        data = bundle.read_file(package, name)
        require(hashlib.sha256(data).hexdigest() == digest, 'package differs from external manifest')
        files[name] = data
    bundle.private_dir(out.parent)
    require(not out.exists() and not out.is_symlink() and not out.is_relative_to(prefix),
            'use a fresh directory outside the live prefix')
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        stage = Path(temp) / 'pair'
        folder = stage / 'files'
        folder.mkdir(mode=0o700, parents=True)
        for name, data in files.items():
            dest = folder / name
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with dest.open('xb') as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
        digests = {name: sha(data) for name, data in files.items()}
        with (stage / 'manifest.json').open('xb') as f:
            f.write(encode(digests))
            f.flush()
            os.fsync(f.fileno())
        for base, _, _ in os.walk(stage, topdown=False):
            bundle.syncdir(base)
        require(plan(prefix, generation, manifest_path, port)[0] == inventory, 'gateway changed during conversion')
        stage.rename(out)
        bundle.syncdir(out.parent)


def candidate_manifest(inventory, files, signed, prepared, expected):
    require(sha(encode(inventory)) == expected, 'gateway changed since validation')
    require(all(p in ('core', 'ui') or p.startswith('assets/') for p in signed)
            and {'core', 'ui', 'assets/index.html'} <= signed.keys(), 'requires Core and UI only')
    digests = {name: sha(data) for name, data in files.items()}
    digests.update(signed)
    manifest = prepared / 'manifest.json'
    require(bundle.manifest(manifest) == digests, 'candidate differs from the reviewed inputs')
    return manifest


def activate(prefix, generation, manifest_path, port, signed, prepared, expected):
    inventory, files = plan(prefix, generation, manifest_path, port)
    manifest = candidate_manifest(inventory, files, signed, prepared, expected)
    bundle.install(prefix, prepared / 'files', manifest)


def resume_activate(prefix, generation, manifest_path, port, signed, prepared, expected):
    # Explicit retry while stopped. Never treat a changed runtime state as a seed.
    current = bundle.active(prefix)
    require(current is not None, 'no selection to resume')
    inventory, files = derive(prefix, generation, manifest_path, port)
    manifest = candidate_manifest(inventory, files, signed, prepared, expected)
    if current == generation:
        bundle.install(prefix, prepared / 'files', manifest)
        current = bundle.active(prefix)
    bundle.verify_offline(prefix, current, manifest)
    require(bundle.read_file(prefix / current, '.previous') == generation.encode(),
            'candidate has a different predecessor')
    state = bundle.state_path(prefix, current)
    paths = {name[6:] for name in files if name.startswith('state/')}
    require({p.relative_to(state).as_posix() for p in state.rglob('*')} == paths | {'legacy'},
            'unexpected files in stopped candidate')
    bundle.private_dir(state / 'legacy')
    for name in paths:
        meta = (state / name).lstat()
        mode = 0o400 if name == 'FORMAT' else 0o600
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
                meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == mode and
                bundle.read_file(state, name) == files['state/' + name],
                'candidate state changed since activation')
    bundle.syncdir(prefix)
    return current


def rollback(prefix, generation, manifest_path, candidate, candidate_manifest):
    require(bundle.active(prefix) == candidate, 'stale paired generation')
    bundle.verify_offline(prefix, candidate, candidate_manifest)
    require(bundle.read_file(prefix / candidate, '.previous') == generation.encode(),
            'unexpected previous generation')
    state = bundle.state_path(prefix, candidate)
    require(bundle.read_file(state, 'FORMAT') == PAIR, 'wrong candidate format')
    _, raw, inventory = snapshot(prefix, generation, manifest_path)
    saved = bundle.read_file(state, 'inventory.json')
    require(sha(saved) == bundle.manifest(candidate_manifest)['state/inventory.json'],
            'changed backup inventory')
    stored = decode(saved)
    require(all(stored.get(k) == v for k, v in inventory.items()) and
            bundle.read_file(state, 'legacy/spec.json') == raw, 'legacy recovery pair changed')
    bundle.switch(prefix, generation)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', type=Path, required=True)
    parser.add_argument('--generation', required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--port', type=int, required=True)
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('plan')
    stage = commands.add_parser('prepare')
    stage.add_argument('--package', required=True, type=Path)
    stage.add_argument('--package-manifest', required=True, type=Path)
    stage.add_argument('--out', required=True, type=Path)
    stage.add_argument('--expected', required=True)
    for action in ('activate', 'resume-activate'):
        switch = commands.add_parser(action)
        switch.add_argument('--package-manifest', required=True, type=Path)
        switch.add_argument('--out', required=True, type=Path)
        switch.add_argument('--expected', required=True)
    revert = commands.add_parser('rollback')
    revert.add_argument('--candidate', required=True)
    revert.add_argument('--candidate-manifest', required=True, type=Path)
    args = parser.parse_args()
    with bundle.locked(args.prefix):
        common = (args.prefix, args.generation, args.manifest, args.port)
        if args.operation == 'plan':
            inventory, _ = plan(*common)
            print(json.dumps(dict(inventory, expected=sha(encode(inventory)))))
        elif args.operation == 'rollback':
            rollback(*common[:3], args.candidate, args.candidate_manifest)
        elif args.operation in ('activate', 'resume-activate'):
            operation = activate if args.operation == 'activate' else resume_activate
            selected = operation(*common, bundle.manifest(args.package_manifest), args.out, args.expected)
            if selected:
                print(selected)
        else:
            prepare(*common, args.package, bundle.manifest(args.package_manifest), args.out, args.expected)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, UnicodeError, KeyError, subprocess.SubprocessError) as exc:
        print('offline-plan:', exc, file=sys.stderr)
        sys.exit(1)
