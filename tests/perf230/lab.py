"""Изоляция, общие маршруты и независимые свидетели пути."""
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess as sp
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ORIGIN = {4: '203.0.113.7', 6: '2001:db8:99::7'}
OTHER = {4: '203.0.113.8', 6: '2001:db8:99::8'}
CLIENT = {4: '10.17.0.2', 6: 'fd00:17::2'}
WAN_SOURCE6 = 'fd00:18::1'
PROBES = ('1.1.1.1', '8.8.8.8')
UUID = '8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124'
MTU, PORT = 1500, 10443
BRIDGE_MAC = '02:00:00:00:00:01'


def need(ok, problem):
    if not ok:
        raise RuntimeError(str(problem))


def run(*cmd, timeout=20, **kw):
    return sp.run(cmd, check=True, timeout=timeout, **kw)


def text(*cmd, **kw):
    return run(*cmd, stdout=sp.PIPE, text=True, **kw).stdout


def wait(label, fn, seconds=20):
    end = time.monotonic() + seconds
    while True:
        result = fn()
        if result:
            return result
        need(time.monotonic() < end, f'таймаут: {label}')
        time.sleep(.025)


def save(path, data):
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2, allow_nan=False) + '\n')
    tmp.replace(path)


def net(ns):
    return ['ip', 'netns', 'exec', ns] if ns else []


def nft(ns, data):
    run(*net(ns), 'nft', '-f', '-', input=data, text=True)


def nft_json(ns, *args):
    return json.loads(text(*net(ns), 'nft', '-j', *args))['nftables']


def comments(table, comment):
    return sum(e['counter']['packets'] for item in table if (r := item.get('rule'))
               and r.get('comment') == comment for e in r['expr'] if 'counter' in e)


def sha(path):
    digest = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024**2), b''):
            digest.update(chunk)
    return digest.hexdigest()


def node_ip(i):
    return f'10.{20+i}.0.2'


def origin_source(i):
    return f'10.{30+i}.0.1'


def veth_mac(sub, side):
    return f'02:00:00:00:{sub:02x}:{side:02x}'


def custody():
    return [os.readlink('/proc/self/ns/' + k) for k in ('net', 'mnt', 'pid')]


def cell_protocol(cell):
    if cell['suite'] == 'failover':
        return cell['protocol']
    if cell['suite'] == 'resources' or cell.get('mode') == 'vless':
        return 'vless'
    return None


def plugin_metadata(a, plugin, dest, core, revision):
    """build-libs даёт бинарники, pack-s2p — реестр видов. Не брать схемы из текущего HEAD."""
    manifest = dest/'plugin.json'
    if manifest.is_file():
        source = 'package'
    elif a.plugin_meta is not None:
        src = a.plugin_meta/plugin
        shutil.copy2(src/'plugin.json', manifest)
        if (src/'kinds').is_dir():
            shutil.copytree(src/'kinds', dest/'kinds', dirs_exist_ok=True)
        source = str(src)
    else:
        prefix = f'plugins/{plugin}/'
        try:
            repo = HERE.parents[1]
            commit = text('git', '-C', repo, 'rev-parse', '--verify', '--end-of-options',
                          revision+'^{commit}', stderr=sp.DEVNULL).strip()
            files = text('git', '-C', repo, 'ls-tree', '-r', '--name-only', commit, '--',
                         prefix+'plugin.json', prefix+'kinds').splitlines()
            need(prefix+'plugin.json' in files, f'в ревизии {commit} нет {prefix}plugin.json')
            for path in files:
                dst = dest/path.removeprefix(prefix)
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(text('git', '-C', repo, 'show', f'{commit}:{path}'))
        except (OSError, sp.SubprocessError) as e:
            raise RuntimeError(f'{plugin}: нет plugin.json, ревизия {revision!r} недоступна; '
                               'укажите --plugin-meta /путь/к/соответствующему/plugins') from e
        source = 'git:'+commit
    raw = manifest.read_text()
    if '@VERSION@' in raw:
        manifest.write_text(raw.replace('@VERSION@', core))
    desc = json.loads(manifest.read_text())
    need(desc.get('id') == plugin and desc.get('version'), f'{manifest}: неверные id/version')
    if plugin != 'net1':
        kinds = desc.get('steer', {}).get('kinds', [])
        kind = next((k for k in kinds if k.get('name') == f'tunnel:{plugin}'), {})
        schema = (dest/kind.get('keys', '')).resolve()
        need(schema.is_relative_to(dest.resolve()) and schema.is_file() and kind.get('helper'),
             f'{manifest}: нет tunnel:{plugin}, его helper или схемы {schema.name}; нужен полный комплект')
    return source


def stage(a, work, cells, env):
    work.mkdir()
    dist = work/'dist'
    dist.mkdir()
    wanted = {p for c in cells if (p := cell_protocol(c))}
    inventory = {str(a.steer_bin): sha(a.steer_bin)}
    shutil.copy2(a.steer_bin, dist/'steerd')
    for lib in sorted(a.pkg.glob('libsteer*.so*')):
        if lib.is_file():
            inventory[str(lib)] = sha(lib)
            shutil.copy2(lib, dist/lib.name)
    version_env = {**env, 'LD_LIBRARY_PATH': str(dist)}
    version = text(dist/'steerd', '--version', env=version_env).strip()
    core = json.loads(text(dist/'steerd', 'version', '--json', env=version_env)) if wanted else {}
    sources, problems = {}, {}
    for plugin in sorted(wanted | ({'net1'} if wanted else set())):
        src = a.pkg/'plugins'/plugin
        dst = dist/'plugins'/plugin
        try:
            binary = 'lib/libs2p-net.so.1' if plugin == 'net1' else f'bin/{plugin}'
            need((src/binary).is_file() and (plugin == 'net1' or os.access(src/binary, os.X_OK)),
                 f'нет файла {src/binary} (или он не исполняемый)')
            shutil.copytree(src, dst)
            sources[plugin] = plugin_metadata(a, plugin, dst, core['core'], core['rev'])
            for file in sorted(dst.rglob('*')):
                if file.is_file():
                    rel = file.relative_to(dst)
                    original = src/rel
                    if original.is_file():
                        inventory[str(original)] = sha(original)
                    if rel.parts[0] in ('plugin.json', 'kinds'):
                        inventory[f'staged:plugins/{plugin}/{rel}'] = sha(file)
        except (OSError, ValueError, RuntimeError) as e:
            problems[plugin] = str(e)
    for name in sorted({'xray' if p == 'vless' else 'hy2' for p in wanted}):
        path = getattr(a, name)
        try:
            need(os.access(path, os.X_OK) and path.is_file(), f'нет исполняемого {path}')
            shutil.copy2(path, work/name)
            inventory[str(path)] = sha(path)
        except (OSError, RuntimeError) as e:
            problems[name] = str(e)
    for p in (HERE/'traffic.py', HERE.parent/'torrent-samples.py'):
        shutil.copy2(p, work/p.name)
    return inventory, version, sources, problems


def private_mounts(log):
    visible = Path('/run')
    run('mount', '-t', 'tmpfs', 'tmpfs', visible)
    (visible/'report').mkdir()
    run('mount', '--bind', log, visible/'report')
    work = visible/'perf230'
    work.mkdir()
    for p in (visible/'report/inputs').iterdir():
        (work/p.name).symlink_to(p)
    for p in ('/tmp', '/var', '/etc'):
        run('mount', '-t', 'tmpfs', 'tmpfs', p)
    Path('/var/run').symlink_to('/run')
    Path('/etc/mtab').symlink_to('/proc/mounts')
    Path('/etc/steer').mkdir()
    Path('/etc/hosts').write_text('127.0.0.1 localhost\n::1 localhost\n')
    Path('/etc/nsswitch.conf').write_text('hosts: files dns\n')
    Path('/etc/resolv.conf').write_text(f'nameserver {OTHER[4]}\noptions timeout:1 attempts:2 ndots:1\n')
    run('mount', '-t', 'sysfs', '-o', 'ro', 'sysfs', '/sys')
    os.chdir(work)
    return work


def children(pid):
    paths = Path(f'/proc/{pid}/task').glob('*/children')
    result = set()
    for p in paths:
        try:
            result.update(map(int, p.read_text().split()))
        except FileNotFoundError:
            pass
    return result


class Lab:
    def __init__(self, work, case, n=1, mirror=False):
        self.work, self.case, self.n, self.mirror = work, case, n, mirror
        self.log = Path('/run/report')/case
        self.log.mkdir()
        self.tmp = work/'case'
        self.tmp.mkdir()
        self.procs, self.names, self.serial = [], [], 0
        self.exe = work/'dist/steerd'

    def __enter__(self):
        try:
            self.setup()
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise
        return self

    def __exit__(self, typ, val, tb):
        try:
            if typ:
                self.diagnostics()
        finally:
            # Убиваем и потомков steerd, прежде чем удалять ns/сокеты. PID 1 — последний барьер.
            pids = {p.pid for p in self.procs if p.poll() is None}
            pending = list(pids)
            while pending:
                new = children(pending.pop()) - pids
                pids.update(new)
                pending.extend(new)
            for p in pids:
                try:
                    os.kill(p, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            for p in self.procs:
                p.wait(timeout=5)
            for ns in reversed(self.names):
                run('ip', 'netns', 'del', ns)
            # Удаление peer удаляет veth в router; мост остаётся.
            if Path('/sys/class/net/br-lan').exists():
                run('ip', 'link', 'del', 'br-lan')
            for table in ('steer', 'perf'):
                sp.run(['nft', 'delete', 'table', 'inet', table], stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            run('conntrack', '-F', stdout=sp.DEVNULL, stderr=sp.DEVNULL)
            shutil.rmtree(self.tmp)

    def diagnostics(self):
        def capture(f, *cmd):
            f.write(('\n$ '+' '.join(cmd)+'\n').encode())
            f.flush()
            try:
                sp.run(cmd, stdout=f, stderr=sp.STDOUT, timeout=5, check=False)
            except (OSError, sp.SubprocessError) as e:
                f.write((str(e)+'\n').encode())  # Не заслонять исходный отказ снимком диагностики.

        for label, cmd in {'nft': ('nft', 'list', 'ruleset'), 'route': ('ip', 'route', 'show', 'table', 'all'),
                           'route6': ('ip', '-6', 'route', 'show', 'table', 'all'),
                           'listen': ('ss', '-Hlnptu'), 'links': ('ip', '-d', 'link', 'show')}.items():
            with (self.log/f'error-{label}.log').open('wb') as f:
                capture(f, *cmd)
        with (self.log/'error-ipv6-peers.log').open('wb') as f:
            for ns in ('', *self.names):
                for args in (('-br', '-6', 'addr'), ('-6', 'route', 'show', 'table', 'all'),
                             ('-6', 'rule'), ('-6', 'neigh'), ('-s', 'link')):
                    capture(f, *net(ns), 'ip', *args)
                capture(f, *net(ns), 'sysctl', 'net.ipv6.conf.all.forwarding', 'net.ipv6.conf.all.disable_ipv6')
            capture(f, 'sysctl', 'net.bridge.bridge-nf-call-ip6tables')
            capture(f, 'conntrack', '-L', '-f', 'ipv6', '-p', 'tcp', '-d', OTHER[6], '--dport', '9100')

    def setup(self):
        run('ip', 'link', 'set', 'lo', 'up')
        for name in ('lan', 'wan', 'internet', *(f'node{i}' for i in range(self.n))):
            run('ip', 'netns', 'add', name)
            self.names.append(name)
            run('ip', '-n', name, 'link', 'set', 'lo', 'up')
        # У стенда статическая топология. Не зависеть от RA, MLD, первого
        # таймера NDP и наличия загруженного на хосте br_netfilter.
        for ns in ('', *self.names):
            run(*net(ns), 'sysctl', '-qw', 'net.ipv6.conf.all.disable_ipv6=0',
                'net.ipv6.conf.default.disable_ipv6=0', 'net.ipv6.conf.all.accept_ra=0',
                'net.ipv6.conf.default.accept_ra=0')
        if Path('/proc/sys/net/bridge/bridge-nf-call-ip6tables').exists():
            run('sysctl', '-qw', 'net.bridge.bridge-nf-call-ip6tables=0')
        run('ip', 'link', 'add', 'br-lan', 'address', BRIDGE_MAC,
            'type', 'bridge', 'stp_state', '0', 'forward_delay', '0', 'mcast_snooping', '0')
        self.link('', 'lan', 'lan0', 'eth0', 17, bridge=True)
        self.link('', 'wan', 'wan0', 'edge0', 18)
        self.link('wan', 'internet', 'net0', 'eth0', 19)
        for i in range(self.n):
            self.link('', f'node{i}', f'node{i}', 'edge0', 20+i)
            self.link(f'node{i}', 'internet', 'net0', f'peer{i}', 30+i)
            for addr in (*ORIGIN.values(), *OTHER.values(), *PROBES):
                self.route(f'node{i}', addr, f'10.{30+i}.0.2' if ':' not in addr else f'fd00:{30+i}::2')
            if self.mirror:
                for fam, addr in ORIGIN.items():
                    self.addr(f'node{i}', addr, fam, 'edge0')
                # Для on-link policy route Steer соседом служит зеркальный
                # адрес origin, не адрес обычного gateway этого veth.
                self.neigh6('', f'node{i}', ORIGIN[6], veth_mac(20+i, 2))
                run(*net(f'node{i}'), 'ip', 'route', 'add', '10.17.0.0/24', 'via', f'10.{20+i}.0.1')
                run(*net(f'node{i}'), 'ip', '-6', 'route', 'add', 'fd00:17::/64', 'via', f'fd00:{20+i}::1')
        for ns in ('', 'wan'):
            run(*net(ns), 'sysctl', '-qw', 'net.ipv4.ip_forward=1', 'net.ipv6.conf.all.forwarding=1',
                'net.ipv4.conf.all.rp_filter=0', 'net.ipv4.conf.default.rp_filter=0')
        for ns, v4, v6 in [('lan', '10.17.0.1', 'fd00:17::1'), ('', '10.18.0.2', 'fd00:18::2'),
                            ('wan', '10.19.0.2', 'fd00:19::2'), ('internet', '10.19.0.1', 'fd00:19::1')]:
            run(*net(ns), 'ip', 'route', 'add', 'default', 'via', v4)
            run(*net(ns), 'ip', '-6', 'route', 'add', 'default', 'via', v6)
        for fam, addr in [*ORIGIN.items(), *OTHER.items(), *((4, p) for p in PROBES)]:
            self.addr('internet', addr, fam, 'lo')
        self.firewall(False)
        run('conntrack', '-F', stdout=sp.DEVNULL, stderr=sp.DEVNULL)

    @staticmethod
    def addr(ns, addr, fam, dev):
        run(*net(ns), 'ip', f'-{fam}', 'addr', 'add', addr + ('/128' if fam == 6 else '/32'), 'dev', dev,
            *(['nodad'] if fam == 6 else []))

    @staticmethod
    def route(ns, addr, gateway):
        run(*net(ns), 'ip', '-6' if ':' in addr else '-4', 'route', 'add', addr, 'via', gateway)

    @staticmethod
    def neigh6(ns, dev, peer, mac):
        run(*net(ns), 'ip', '-6', 'neigh', 'replace', peer, 'lladdr', mac, 'nud', 'permanent', 'dev', dev)

    @staticmethod
    def link(a, b, d, e, sub, bridge=False):
        run(*net(a), 'ip', 'link', 'add', d, 'type', 'veth', 'peer', 'name', e, 'netns', b)
        if bridge:
            run('ip', 'link', 'set', d, 'master', 'br-lan')
            run('ip', 'link', 'set', 'br-lan', 'mtu', str(MTU), 'up')
        for ns, dev, addrdev, side in ((a, d, 'br-lan' if bridge else d, 1), (b, e, e, 2)):
            run(*net(ns), 'ip', 'link', 'set', dev, 'address', veth_mac(sub, side), 'mtu', str(MTU), 'up')
            run(*net(ns), 'ip', 'addr', 'add', f'10.{sub}.0.{side}/24', 'dev', addrdev)
            run(*net(ns), 'ip', '-6', 'addr', 'add', f'fd00:{sub}::{side}/64', 'dev', addrdev, 'nodad')
        Lab.neigh6(a, 'br-lan' if bridge else d, f'fd00:{sub}::2', veth_mac(sub, 2))
        Lab.neigh6(b, e, f'fd00:{sub}::1', BRIDGE_MAC if bridge else veth_mac(sub, 1))

    def firewall(self, offload, exclude=None, software_tunnel=False, original_only=False):
        present = sp.run(['nft', 'list', 'table', 'inet', 'perf'], capture_output=True).returncode == 0
        devices = ', '.join(['br-lan', 'wan0', *(['node0'] if self.mirror else [])])
        # Не исключаем весь LAN; при protected P2P исключается адрес назначения в обоих направлениях.
        guard = '' if exclude is None else (
            f'ip saddr != {ORIGIN[4]} ip daddr != {ORIGIN[4]} ' if exclude == 4 else
            f'ip6 saddr != {ORIGIN[6]} ip6 daddr != {ORIGIN[6]} ')
        # Inner VLESS должен остаться в TUN, а контрольный WAN — по-прежнему
        # выгружаться. Наличие/отсутствие TUN в devices само по себе этого не доказывает.
        tunnel_guard = 'ct mark & 0x0ff00000 == 0 ' if software_tunnel else ''
        # В IPv6 relay исходный пакет несёт метку policy route, ответ — нет.
        # Добавляем двустороннюю запись по исходному пакету, не по ответу.
        direction = 'ct direction original ' if original_only else ''
        flow_add = direction + 'meta l4proto { tcp, udp } flow add @fast counter'
        rules = [tunnel_guard + flow_add] if exclude is None else [
            guard + flow_add, f'meta nfproto ipv{10-exclude} ' + flow_add]
        nft('', ('delete table inet perf\n' if present else '') + f'''table inet perf {{
        {f'flowtable fast {{ hook ingress priority 0; devices = {{ {devices} }}; }}' if offload else ''}
        chain forward {{ type filter hook forward priority 0; policy accept;
            {chr(10).join(rules) if offload else ''}
        }}
        chain nat {{ type nat hook postrouting priority srcnat + 5; policy accept;
            oifname "wan0" ip saddr 10.17.0.0/24 masquerade
            oifname "wan0" ip6 saddr fd00:17::/64 snat ip6 to {WAN_SOURCE6}
        }}
        }}''')

    def counters(self, guard=False):
        dst = (f'ip daddr {ORIGIN[4]}', f'ip6 daddr {ORIGIN[6]}')
        rules = []
        for name, dev in [('wan', 'eth0'), *((f'node{i}', f'peer{i}') for i in range(self.n))]:
            for ver, match in zip((4, 6), dst):
                rules.append(f'iifname "{dev}" {match} meta l4proto {{ tcp, udp }} '
                             f'counter name {name}{ver}' + (' drop' if name == 'wan' and guard else ''))
        counters = '\n'.join(f'counter {role}{ver} {{}}' for role in (
            'wan', *(f'node{i}' for i in range(self.n))) for ver in (4, 6))
        nft('internet', f'table inet path {{ {counters}\n chain input {{ type filter hook input priority -10; '
                       f'policy accept;\n{chr(10).join(rules)}\n}}\n}}')

    def counts(self):
        return {r['name']: r['packets'] for e in nft_json('internet', 'list', 'counters', 'inet')
                if (r := e.get('counter')) and r['table'] == 'path'}

    def evidence(self, before, key):
        after = self.counts()
        delta = {k: after[k]-v for k, v in before.items()}
        need(delta[key] > 0 and not any(v for k, v in delta.items() if k != key), (key, delta))
        return delta

    def start(self, ns, name, *cmd, env=None):
        self.serial += 1
        with (self.log/f'{self.serial:03}-{name}.log').open('wb') as f:
            p = sp.Popen([*net(ns), *cmd], stdin=sp.DEVNULL, stdout=f, stderr=sp.STDOUT,
                         env={**os.environ, 'GOMAXPROCS': '2', **(env or {})})
        self.procs.append(p)
        return p

    def worker(self, ns, *argv, timeout=30):
        return json.loads(text(*net(ns), sys.executable, '-Bu', self.work/'traffic.py', *map(str, argv), timeout=timeout))

    def service(self, ns, *argv):
        ready = self.tmp/f'ready-{self.serial}'
        p = self.start(ns, argv[0], sys.executable, '-Bu', self.work/'traffic.py', *map(str, argv), ready)
        wait(f'{ns} {argv[0]} listen', lambda: need(p.poll() is None, f'{argv[0]} завершился') or ready.exists())
        return p

    def upstream(self, protocol, i):
        addr, ns = node_ip(i), f'node{i}'
        conf = self.tmp/f'{protocol}-{i}.json'
        if protocol == 'vless':
            save(conf, {'log': {'loglevel': 'warning'}, 'inbounds': [{'listen': addr, 'port': PORT,
                         'protocol': 'vless', 'settings': {'decryption': 'none', 'clients': [{'id': UUID}]}}],
                        'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow'}]}}]})
            cmd = (self.work/'xray', 'run', '-c', conf)
        else:
            cert, key = self.tmp/'cert.pem', self.tmp/'key.pem'
            if not cert.exists():
                run('openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'ec', '-pkeyopt',
                    'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=perf230',
                    '-keyout', key, '-out', cert, stderr=sp.DEVNULL)
            save(conf, {'listen': f'{addr}:{PORT}', 'tls': {'cert': str(cert), 'key': str(key)},
                        'auth': {'type': 'password', 'password': 'fixture'}})
            cmd = (self.work/'hy2', 'server', '-c', conf)
        p = self.start(ns, f'{protocol}-{i}', *cmd)
        wait(f'{ns} слушает {protocol}', lambda: need(p.poll() is None, f'{protocol} завершился') or
             text(*net(ns), 'ss', '-Hln' + ('t' if protocol == 'vless' else 'u'), f'sport = :{PORT}').strip())
        return p

    def output(self, proto, nodes=(0,), **keys):
        sub = self.tmp/('sub-' + proto + '-' + ''.join(map(str, nodes)))
        base = f'vless://{UUID}@' if proto == 'vless' else 'hysteria2://fixture@'
        query = '?security=none&type=tcp' if proto == 'vless' else '/?insecure=1'
        sub.write_text(''.join(f'{base}{node_ip(i)}:{PORT}{query}#{"primary" if i == 0 else "spare"}\n' for i in nodes))
        return dict(kind='tunnel', protocol=proto, subscription=str(sub), nodes=list(range(len(nodes))),
                    on_fail='drop', **keys)

    def apply(self, spec, workers=1, watch=True):
        self.spec = self.tmp/'spec.json'
        save(self.spec, {'version': 2, 'lan': {'devices': ['br-lan']}, **spec})
        shutil.copy2(self.spec, self.log/'spec.json')
        state = self.tmp/'state'
        state.mkdir()
        tunnels = [name for name, out in spec['outputs'].items() if out['kind'] == 'tunnel']
        self.sock = self.tmp/'ctl'
        self.env = {**os.environ, 'LD_LIBRARY_PATH': str(self.exe.parent),
                    'STEER_PLUGINS_ROOT': str(self.exe.parent/'plugins'), 'STEER_TUN_THREADS': str(workers),
                    'STEER_TUN_SPARES': '0'}
        if tunnels:
            # Старт демона допускает недоступный вид и всё равно может применить nft.
            # Строгий dry-run даёт причину вместо ожидания никогда не созданного helper.
            compiled = sp.run([self.exe, 'apply', '--dry-run', '--spec', self.spec, '--state-dir', state],
                              env=self.env, stdout=sp.PIPE, stderr=sp.PIPE, text=True, timeout=30)
            (self.log/'compile.nft').write_text(compiled.stdout)
            (self.log/'compile.stderr').write_text(compiled.stderr)
            need(compiled.returncode == 0 and 'map tcp_redir' in compiled.stdout,
                 f'не скомпилирован туннель/REDIRECT: {compiled.stderr.strip() or "нет карты tcp_redir"}')
        flags = ['--watch'] if watch else []
        self.daemon = self.start('', 'steerd', self.exe, 'daemon', *flags, '--supervise', '--apply',
                                 '--spec', self.spec, '--state-dir', state, '--socket', self.sock, env=self.env)

        def ready():
            need(self.daemon.poll() is None, 'steerd завершился')
            return self.sock.is_socket() and sp.run(['nft', 'list', 'table', 'inet', 'steer'],
                                                    capture_output=True).returncode == 0
        wait('steerd ctl + nft', ready)
        wait('DNS Steer :5300', lambda: need(self.daemon.poll() is None, 'steerd завершился') or
             text('ss', '-Hlnu', 'sport = :5300').strip())
        if tunnels:
            text('nft', 'list', 'map', 'inet', 'steer', 'tcp_redir')

    def wait_tunnel(self, proto, name='path', node=None, *, timeout=30, upstream=None):
        phase = 'помощник ещё не опрошен'

        def ready():
            nonlocal phase
            need(self.daemon.poll() is None, 'steerd завершился')
            need(upstream is None or upstream.poll() is None, f'{proto}: сервер завершился')
            state = self.state(proto, name)
            supervisor = self.ctl('helper '+name)
            phase = f'status={state}, ctl={supervisor}'
            if state.get('up') is not True or node is not None and state.get('node') != node:
                return None
            if supervisor.get('up') is not True or state.get('pid') not in children(self.daemon.pid):
                return None
            conf = json.loads((self.tmp/f'state/plugin/{proto}/{name}.json').read_text())['output']
            mark, port = int(str(conf['mark']), 0), int(conf['tcp_port'])
            redir = text('nft', 'list', 'map', 'inet', 'steer', 'tcp_redir')
            phase = f'нет живого слушателя/REDIRECT для mark={mark:#x}, port={port}; карта: {redir.strip()}'
            if redir_binding(redir, mark, port) and text('ss', '-Hlnt', f'sport = :{port}').strip():
                return state
            return None

        try:
            return wait(f'{proto}/{name}: helper, PID и TCP REDIRECT', ready, timeout)
        except RuntimeError as e:
            raise RuntimeError(f'{e}; {phase}') from e

    def state(self, proto, name='path'):
        try:
            return json.loads((self.tmp/f'state/plugin/{proto}/{name}.status.json').read_text())
        except FileNotFoundError:
            return {}

    def ctl(self, cmd):
        with self.control(cmd) as s, s.makefile('rb') as f:
            msg = json.loads(f.readline())
        need(msg['code'] == 0, msg)
        return json.loads(msg['stdout'])

    def control(self, cmd):
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(3)
        try:
            s.connect(str(self.sock))
            s.sendall((cmd+'\n').encode())
            s.shutdown(socket.SHUT_WR)
            return s
        except BaseException:
            s.close()
            raise

    def targets(self, *addresses, label='ips'):
        dst = self.tmp/label
        dst.write_text(''.join(a + ('/128\n' if ':' in a else '/32\n') for a in addresses))
        return {'prefixes_file': str(dst)}

    def steer_rules(self):
        return nft_json('', 'list', 'table', 'inet', 'steer')

    def ct(self, fam, proto, dst, port, src=None):
        cmd = ['conntrack', '-L', '-f', 'ipv'+str(fam), '-p', proto, '-d', dst, '--dport', str(port)]
        if src:
            cmd.extend(['-s', src])
        return text(*cmd, stderr=sp.DEVNULL).splitlines()

    def tun(self, proto):
        conf = json.loads((self.tmp/f'state/plugin/{proto}/path.json').read_text())
        dev = conf['output']['device']
        return json.loads(text('ip', '-j', '-s', 'link', 'show', dev))[0]['stats64']


def redir_binding(mapping, mark, port):
    pairs = re.findall(r'(0x[0-9a-fA-F]+|[0-9]+)\s*:\s*([0-9]+)(?=\s|,|})', mapping)
    return (mark, port) in {(int(k, 0), int(v)) for k, v in pairs}


def offloaded(lines):
    return sum(bool(re.search(r'\[(?:HW_)?OFFLOAD\]', s)) for s in lines)
