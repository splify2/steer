"""Plan a stopped v2.7.x gateway and an opt-in local v3 management profile.

The optional migration profile moves LAN execution into the signed Linux Core.
Only mirror complete direct/block policies to the separate SOCKS entry.
"""
import argparse
import copy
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
from lan_profile import decode, encode, require, sha, engine_env

FORMATS = {('steer-legacy-v' + version + '\n').encode(): version for version in bundle.NET1_BY_RELEASE}
PAIR = b'steer-linux-paired-v27-v3\n'


def policy_options(group):
    group.add_argument('--retain-policy', dest='profile', action='store_const', const='retain',
                       default='mirror', help='leave LAN under external management')
    group.add_argument('--migrate-policy', dest='profile', action='store_const', const='migrate',
                       help='transfer LAN to the signed Linux Core in a dedicated namespace')


def project(policy, port):
    require(type(port) is int and 1024 <= port <= 65535, 'explicit local port required')
    require(type(policy) is dict and policy.keys() == {'version', 'lan', 'outputs', 'rules'}
            and type(policy['version']) is int and policy['version'] == 2 and policy['lan'] == {'devices': ['br-lan']},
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


def parse_spec(raw, name):
    if name == 'spec.json':
        return decode(raw)
    try:
        import yaml
    except ImportError:
        raise ValueError('PyYAML required for spec.yaml') from None

    class Reader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            pairs = self.construct_pairs(node, deep=deep)
            require(all(type(k) is str for k, _ in pairs) and len(dict(pairs)) == len(pairs),
                    'invalid YAML mapping')
            return dict(pairs)

    try:
        depth = 0
        for event in yaml.parse(raw, Loader=Reader):
            require(not getattr(event, 'anchor', None) and not getattr(event, 'tag', None),
                    'unsupported YAML reference or tag')
            if isinstance(event, yaml.events.CollectionStartEvent):
                depth += 1
                require(depth <= 12, 'YAML nesting limit')
            if isinstance(event, yaml.events.CollectionEndEvent):
                depth -= 1
        return yaml.load(raw, Loader=Reader)
    except (yaml.YAMLError, ValueError, OverflowError):
        raise ValueError('invalid or unsupported YAML document') from None


def retained(name):
    return name in {'select', 'sub.txt', 'sub.userinfo'} or re.fullmatch(
        r'(?:subs|lists|awg|xsteer|warp|plugins|rpcd|ui|splify2)(?:/[a-zA-Z0-9_][a-zA-Z0-9._-]{0,95}){1,5}', name)


def private_copy(state, name, limit):
    meta = (state / name).lstat()
    require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.geteuid() and meta.st_nlink == 1
            and stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_size <= limit,
            'expected a bounded private single-link file')
    data = bundle.read_file(state, name)
    require(len(data) == meta.st_size, 'state changed while reading')
    return data, meta


def snapshot(prefix, current, manifest_path):
    bundle.verify_offline(prefix, current, manifest_path)
    expected = bundle.manifest(manifest_path)
    state = bundle.state_path(prefix, current)
    generation = prefix / current
    sources = {'spec.json', 'spec.yaml'} & {p.name for p in state.iterdir()}
    release = FORMATS.get(bundle.read_file(state, 'FORMAT'))
    require(len(sources) == 1 and release, 'expected one v2.7 spec')
    runtime_files = bundle.NET1_PATHS.intersection(expected)
    require(not runtime_files or runtime_files == bundle.NET1_BY_RELEASE[release],
            'ngtcp2 series does not match the legacy gateway')
    runtime_files = runtime_files | bundle.PROVIDER_METADATA.intersection(expected)
    name = sources.pop()
    allowed = {'core', 'state/FORMAT', 'state/' + name}
    require(allowed <= expected.keys() and all(path in allowed or path in runtime_files or
            (path.startswith('state/') and retained(path[6:])) for path in expected), 'unsupported gateway')
    raw, spec = private_copy(state, name, 65536)
    inventory = {'generation': current, 'gateway': expected['core'], 'spec': sha(raw),
                 'uid': spec.st_uid, 'gid': spec.st_gid, 'mode': stat.S_IMODE(spec.st_mode)}
    if release != '2.7.0':
        inventory['release'] = release
    if name != 'spec.json':
        inventory['source'] = name
    files = {'state/legacy/' + name: raw}
    runtime = {}
    for path in runtime_files:
        data = bundle.read_file(generation, path)
        require(sha(data) == expected[path], 'changed runtime')
        files[path] = data
        runtime[path] = expected[path]
    if runtime:
        inventory['runtime'] = runtime
    # Only a reviewed subset of this backup may enter the LAN workspace.
    extra = {}
    remaining = 32 * 1024 * 1024
    for p in state.rglob('*'):
        path = p.relative_to(state).as_posix()
        if path in {'FORMAT', name}:
            continue
        if stat.S_ISDIR(p.lstat().st_mode):
            require(path in {'lists', 'plugins', 'subs', 'awg', 'warp', 'xsteer', 'rpcd', 'ui', 'splify2'}
                    or retained(path), 'unexpected state directory')
            bundle.private_dir(p)
            continue
        require(retained(path) and len(extra) < 512, 'unsupported gateway state')
        data, meta = private_copy(state, path, min(remaining, 8 * 1024 * 1024))
        remaining -= len(data)
        extra[path] = [sha(data), meta.st_uid, meta.st_gid, stat.S_IMODE(meta.st_mode)]
        files['state/legacy/' + path] = data
    if extra:
        inventory['retained'] = extra
    return generation / 'core', raw, inventory, files


def plan(prefix, current, manifest_path, port, profile='mirror'):
    require(bundle.active(prefix) == current, 'stale gateway generation')
    return derive(prefix, current, manifest_path, port, profile)


def lan_env(empty, code, inventory):
    env = engine_env(empty)
    runtime = inventory.get('runtime', {})
    if bundle.PROVIDER_METADATA <= runtime.keys():
        # This tree is read-only. Never import manager state, extra hooks or
        # shared objects from the writable backup into the active registry.
        env.update(STEER_PLUGINS_ROOT=str(code/'legacy/plugins'),
                   LD_LIBRARY_PATH=str(code/'legacy'))
    return env


def canonical(gateway, state, name, release, inventory):
    # v1 relative files use cwd. For v2 they are relative to the spec.
    # Here both are explicitly the root of the stopped private state.
    with tempfile.TemporaryDirectory() as td:
        env = lan_env(td, gateway.parent, inventory)
        env['PATH'] = ''
        def run(*cmd):
            result = subprocess.run([gateway, *cmd], timeout=10, cwd=state, env=env,
                                    stdin=subprocess.DEVNULL, capture_output=True)
            require(result.returncode == 0, 'gateway rejected the document')
            return decode(result.stdout)
        version = run('version', '--json')
        require(version['core'] == release and version['crypto'] == {'2.7.0':'2.2','2.7.1':'3.0','2.7.2':'2.3'}[release],
                'gateway version mismatch')
        effective = run('spec', 'convert', '--json', '--spec', state / name)
        require(effective.get('version') == 2, 'expected a canonical v2 document')
        return effective


def retained_policy(effective, state, inventory):
    # Compare resolved paths with the actual retained files. No live external
    # paths are admitted into the candidate by the private prefix adapter.
    paths = set()
    def normalize(value):
        if isinstance(value, dict):
            return {k: normalize(v) for k,v in value.items()}
        if isinstance(value, list):
            return [normalize(v) for v in value]
        if isinstance(value, str) and value.startswith('/'):
            path = Path(value)
            require(path.is_relative_to(state) and '..' not in path.parts,
                    'absolute dependency outside the private state')
            name = path.relative_to(state).as_posix()
            require(name in inventory.get('retained', {}), 'missing retained file')
            paths.add(name)
            return {'state_file': name}
        return value
    doc = normalize(effective)
    return {'policy': sha(encode(doc)), 'dependencies': sorted(paths),
            'outbounds': len(doc.get('outputs', {})), 'rules': len(doc.get('rules', [])),
            'clients': len(doc.get('clients', {})), 'lists': len(doc.get('lists', {})),
            'upstreams': len(doc.get('dns', {}).get('upstreams', {}))}


def portable_policy(effective, state, inventory):
    """Relocate only declared list inputs. Keep mapping order for tag expansion."""
    doc = copy.deepcopy(effective)
    require(doc.get('lan', {}).get('devices') == ['br-lan'] and doc.get('rules'),
            'migration requires explicit br-lan and rules')
    paths = set()
    for output in doc['outputs'].values():
        require(output.get('on_fail') != 'zapret' and 'obfs' not in output,
                'unsupported external action')
        if output['kind'] != 'tunnel':
            require(output['kind'] in ('direct', 'block', 'interface', 'group')
                    and 'over' not in output, 'unsupported LAN kind')
            continue
        require(bundle.PROVIDER_METADATA <= inventory.get('runtime', {}).keys() and
                any(output.get('protocol') in kinds for kinds in bundle.TUNNELS.values()),
                'external provider set required')
        path = Path(output.get('subscription', ''))
        require(path.is_relative_to(state/'subs') and '..' not in path.parts,
                'tunnel requires a private subscription')
        name = path.relative_to(state).as_posix()
        output['subscription'] = name
        paths.add(name)
    # The linked Linux resolver uses the same DNS parser and transport set
    # as the daemon, including DoT, DoH, DoQ and HTTP/3.
    for item in doc.get('lists', {}).values():
        for field in ('prefixes_file', 'domains_file', 'srs'):
            if field not in item:
                continue
            require(isinstance(item[field], list), 'unexpected list format')
            relative = []
            for value in item[field]:
                path = Path(value)
                require(path.is_relative_to(state/'lists') and '..' not in path.parts,
                        'list outside the private lists directory')
                name = path.relative_to(state).as_posix()
                relative.append(name)
                paths.add(name)
            item[field] = relative
    require(sorted(paths) == inventory['dependencies'], 'unsupported LAN dependency')
    return (json.dumps(doc, separators=(',', ':')) + '\n').encode()


def core_plan(core, root, name, inventory):
    with tempfile.TemporaryDirectory() as empty:
        env = lan_env(empty, core.parent, inventory)
        env['PATH'] = ''
        result = subprocess.run([core, '--lan-plan', root/name], cwd=root, env=env,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=10)
        require(result.returncode == 0, 'signed Core rejected LAN plan')
        return decode(result.stdout)


def stage_lan(core, state, inventory, root):
    # Run only on a fresh copy. A daemon write must not change rollback data.
    root.mkdir(mode=0o700)
    data = bundle.read_file(state, 'lan.json')
    require(sha(data) == inventory['lan'], 'LAN plan changed')
    (root/'spec.json').write_bytes(data)
    files = list(inventory['dependencies'])
    if 'select' in inventory.get('retained', {}):
        files.append('select')
    for name in files:
        data, _ = private_copy(state/'legacy', name, 8 * 1024 * 1024)
        require(sha(data) == inventory['retained'][name][0], 'LAN input changed')
        dest = root/name
        dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        dest.write_bytes(data)
    doc = core_plan(core, root, 'spec.json', inventory)
    require(sha(portable_policy(doc, root, inventory)) == inventory['lan'],
            'signed Core changed LAN semantics or ordering')
    with tempfile.TemporaryDirectory() as empty:
        dry_run(core, root, root/'spec.json', lan_env(empty, core.parent, inventory))


def dry_run(core, root, spec, env):
    with tempfile.TemporaryDirectory() as runtime:
        env = dict(env, STEER_PLUGINS_ETC=runtime)
        env['PATH'] = ''
        result = subprocess.run([core, '--lan-check', spec, runtime], cwd=root,
                                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=15)
        require(result.returncode == 0, 'Linux Core failed LAN dry run')


def check_retained(code, state, inventory):
    if inventory.get('profile') == 'migrate':
        with tempfile.TemporaryDirectory() as td:
            stage_lan(code/'core', state, inventory, Path(td)/'policy')
        return
    if inventory.get('profile') != 'retain':
        return
    root = state / 'legacy'
    candidate = canonical(code/'legacy-gateway-v2', root, inventory.get('source','spec.json'),
                          inventory.get('release','2.7.0'), inventory)
    require(all(inventory.get(k) == v for k,v in retained_policy(candidate, root, inventory).items()),
            'candidate changed the legacy policy or file bindings')


def derive(prefix, current, manifest_path, port, profile='mirror', *, core=None):
    require(profile in ('mirror', 'retain', 'migrate'), 'unknown migration profile')
    gateway, raw, inventory, files = snapshot(prefix, current, manifest_path)
    name = inventory.get('source', 'spec.json')
    source = parse_spec(raw, name)
    if profile == 'mirror':
        project(source, port)
    state = bundle.state_path(prefix, current)
    effective = (core_plan(core, state, name, inventory) if core else
                 canonical(gateway, state, name, inventory.get('release','2.7.0'), inventory))
    require(bundle.read_file(state, name) == raw, 'gateway changed during conversion')
    if profile in ('retain', 'migrate'):
        inventory.update(retained_policy(effective, state, inventory))
        inventory.update(profile=profile, syntax='v2' if 'version' in source else 'v1',
                         local_policy='block', path_base='state')
        # LAN clients have no authenticated identity at the SOCKS entry.
        policy = dict(version=2, lan={'devices':['br-lan']}, outputs={'deny':{'kind':'block'}},
                      rules=[dict(name='isolate', to='all', out='deny')])
    else:
        require(effective == source, 'gateway changed source semantics')
        policy = effective
    local = encode(project(policy, port))
    inventory.update({'local': sha(local), 'listen': '127.0.0.1', 'port': port,
                      'rules': len(effective.get('rules', [])), 'capture': 'retain-v2.7'})
    if profile == 'migrate':
        files['state/lan.json'] = portable_policy(effective, state, inventory)
        inventory.update(capture='linux-core', lan=sha(files['state/lan.json']))
    else:
        files['legacy-gateway-v2'] = gateway.read_bytes()
    files.update({'state/FORMAT': PAIR,
                  'state/local.json': local, 'state/inventory.json': encode(inventory)})
    return inventory, files


def check_package(inventory, signed):
    runtime = inventory.get('runtime', {})
    providers = (inventory.get('profile') == 'migrate' and
                 bundle.PROVIDER_METADATA <= runtime.keys())
    allowed = {'core', 'ui'}
    if providers:
        # The operator's old manifest pins the input. Require independent
        # authorization of exactly those bytes by the candidate signer.
        require(all(signed.get(path) == digest for path, digest in runtime.items()),
                'external provider set is not signed for this pair')
        allowed.update(runtime)
    require(all(p in allowed or p.startswith('assets/') for p in signed)
            and {'core', 'ui', 'assets/index.html'} <= signed.keys(), 'unexpected package contents')


def prepare(prefix, generation, manifest_path, port, package, signed, out, expected, profile='mirror'):
    inventory, files = plan(prefix, generation, manifest_path, port, profile)
    require(sha(encode(inventory)) == expected, 'gateway changed after planning')
    check_package(inventory, signed)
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
        require(plan(prefix, generation, manifest_path, port, profile)[0] == inventory, 'gateway changed during conversion')
        stage.rename(out)
        bundle.syncdir(out.parent)


def candidate_manifest(inventory, files, signed, prepared, expected):
    require(sha(encode(inventory)) == expected, 'gateway changed since validation')
    check_package(inventory, signed)
    digests = {name: sha(data) for name, data in files.items()}
    digests.update(signed)
    manifest = prepared / 'manifest.json'
    require(bundle.manifest(manifest) == digests, 'candidate differs from the reviewed inputs')
    return manifest


def activate(prefix, generation, manifest_path, port, signed, prepared, expected, profile='mirror'):
    require(profile != 'migrate', 'LAN migration requires activate-checked')
    inventory, files = plan(prefix, generation, manifest_path, port, profile)
    manifest = candidate_manifest(inventory, files, signed, prepared, expected)
    bundle.install(prefix, prepared / 'files', manifest,
                   before_switch=lambda code,state: check_retained(code,state,inventory))


def resume_activate(prefix, generation, manifest_path, port, signed, prepared, expected, profile='mirror'):
    require(profile != 'migrate', 'LAN migration requires activate-checked')
    # Explicit retry while stopped. Never treat a changed runtime state as a seed.
    current = bundle.active(prefix)
    require(current is not None, 'no selection to resume')
    inventory, files = derive(prefix, generation, manifest_path, port, profile)
    manifest = candidate_manifest(inventory, files, signed, prepared, expected)
    if current == generation:
        bundle.install(prefix, prepared / 'files', manifest,
                       before_switch=lambda code,state: check_retained(code,state,inventory))
        current = bundle.active(prefix)
    bundle.verify_offline(prefix, current, manifest)
    require(bundle.read_file(prefix / current, '.previous') == generation.encode(),
            'candidate has a different predecessor')
    state = bundle.state_path(prefix, current)
    paths = {name[6:] for name in files if name.startswith('state/')}
    dirs = {str(parent) for path in paths for parent in Path(path).parents if str(parent) != '.'}
    require({p.relative_to(state).as_posix() for p in state.rglob('*')} == paths | dirs,
            'unexpected files in stopped candidate')
    for folder in dirs:
        bundle.private_dir(state / folder)
    for name in paths:
        meta = (state / name).lstat()
        mode = 0o400 if name == 'FORMAT' else 0o600
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
                meta.st_uid == os.geteuid() and stat.S_IMODE(meta.st_mode) == mode and
                bundle.read_file(state, name) == files['state/' + name],
                'candidate state changed since activation')
    check_retained(prefix / current, state, inventory)
    bundle.syncdir(prefix)
    return current


def rollback(prefix, generation, manifest_path, candidate, candidate_manifest):
    require(bundle.active(prefix) == candidate, 'stale paired generation')
    bundle.verify_offline(prefix, candidate, candidate_manifest)
    require(bundle.read_file(prefix / candidate, '.previous') == generation.encode(),
            'unexpected previous generation')
    state = bundle.state_path(prefix, candidate)
    require(bundle.read_file(state, 'FORMAT') == PAIR, 'wrong candidate format')
    _, _, inventory, backups = snapshot(prefix, generation, manifest_path)
    saved = bundle.read_file(state, 'inventory.json')
    require(sha(saved) == bundle.manifest(candidate_manifest)['state/inventory.json'],
            'changed backup inventory')
    stored = decode(saved)
    require(all(stored.get(k) == v for k, v in inventory.items()) and
            all(stored.get(k) == inventory.get(k) for k in ('runtime', 'source', 'retained')) and
            all(private_copy(state, path[6:], len(data))[0] == data
                for path, data in backups.items() if path.startswith('state/')), 'legacy recovery pair changed')
    bundle.switch(prefix, generation)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prefix', type=Path, required=True)
    parser.add_argument('--generation', required=True)
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--port', type=int, required=True)
    policy_options(parser.add_mutually_exclusive_group())
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('plan')
    stage = commands.add_parser('prepare')
    stage.add_argument('--package', required=True, type=Path)
    stage.add_argument('--package-manifest', required=True, type=Path)
    stage.add_argument('--out', required=True, type=Path)
    stage.add_argument('--expected', required=True)
    for action in ('activate', 'resume-activate', 'activate-checked'):
        switch = commands.add_parser(action)
        switch.add_argument('--package-manifest', required=True, type=Path)
        switch.add_argument('--out', required=True, type=Path)
        switch.add_argument('--expected', required=True)
        if action == 'activate-checked':
            switch.add_argument('--public-key', type=Path, required=True)
            switch.add_argument('--signature', type=Path, required=True)
    revert = commands.add_parser('rollback')
    revert.add_argument('--candidate', required=True)
    revert.add_argument('--candidate-manifest', required=True, type=Path)
    args = parser.parse_args()
    with bundle.locked(args.prefix):
        common = (args.prefix, args.generation, args.manifest, args.port)
        if args.operation == 'plan':
            inventory, _ = plan(*common, args.profile)
            print(json.dumps(dict(inventory, expected=sha(encode(inventory)))))
        elif args.operation == 'activate-checked':
            import pair_checked
            pair_checked.activate(args)
        elif args.operation == 'rollback':
            rollback(*common[:3], args.candidate, args.candidate_manifest)
        elif args.operation in ('activate', 'resume-activate'):
            operation = activate if args.operation == 'activate' else resume_activate
            selected = operation(*common, bundle.manifest(args.package_manifest), args.out, args.expected, args.profile)
            if selected:
                print(selected)
        else:
            prepare(*common, args.package, bundle.manifest(args.package_manifest), args.out, args.expected, args.profile)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, UnicodeError, KeyError, subprocess.SubprocessError) as exc:
        print('offline-plan:', exc, file=sys.stderr)
        sys.exit(1)
