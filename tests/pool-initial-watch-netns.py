#!/usr/bin/env python3
"""Linux root integration gate. PKG XRAY {vless,socks} [--auto|--initial-down].
Supervised native packages, private LAN and peer netns; only the real proxy can reach either origin.
Run under taskset -c 6,7. No external peers/downloads. Keeps logs on error as well as success.
"""
import argparse
import ast
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time


SELF = Path(__file__).resolve()
WORK = Path('/run/gate')
LOG = WORK / 'logs'
PEER, LAN = (['ip', 'netns', 'exec', name] for name in ('peer', 'lan'))
NODE, TARGET = ('192.0.2.2', '203.0.113.7')
PROBES = ('1.1.1.1', '8.8.8.8')
UUID = '8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124'
BODY = hashlib.shake_256(b'pool-initial-watch').digest(65536)


def require(ok, why):
    if not ok:
        raise RuntimeError(str(why))


def run(*args, **kw):
    return sp.run(args, check=True, timeout=12, **kw)


def note(stage, **data):
    print(json.dumps(dict(stage=stage, **data)), flush=True)


def wait(label, predicate, timeout=12):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        val = predicate()
        if val:
            return val
        time.sleep(0.025)
    raise RuntimeError('timeout: ' + label)


def origin():
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            dst = self.connection.getsockname()[0]
            if dst == TARGET and self.path == '/body':
                b = BODY
            elif dst in PROBES and self.path == '/' and self.headers['Host'] == dst:
                print('probe', dst, flush=True)
                while (mode := (WORK/'mode').read_text()) == 'hold':
                    time.sleep(0.01)
                if mode != 'open':
                    print('refused', dst, flush=True)
                    return  # FIN without a single byte of target response
                b = b'P'
            else:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header('Content-Length', str(len(b)))
            self.end_headers()
            self.wfile.write(b)
    http.server.ThreadingHTTPServer(('0.0.0.0', 80), Handler).serve_forever()


def launch(label, cmd, **kw):
    with (LOG/(label+'.log')).open('wb') as out:
        return sp.Popen(cmd, stdout=out, stderr=sp.STDOUT, stdin=sp.DEVNULL, **kw)


def gate(a):
    run('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    LOG.mkdir(parents=True)
    run('mount', '--bind', a.logs, LOG)
    plugin = 'vless' if a.protocol == 'vless' else 'proxy'
    helpers = WORK / 'plugins'
    exe = WORK / 'steerd'
    helper = helpers / plugin / 'bin' / plugin
    for p in (a.pkg/'steerd', a.pkg/'plugins/net1/lib/libs2p-net.so.1', a.pkg/helper.relative_to(WORK),
              *a.pkg.glob('libsteer*.so.*')):
        dest = WORK / p.relative_to(a.pkg)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(p, dest)
        note('package', file=str(p), sha256=hashlib.sha256(dest.read_bytes()).hexdigest())
    version = (SELF.parents[1] / 'VERSION').read_text().strip()
    for mod in (plugin, 'net1'):
        meta = SELF.parents[1] / 'plugins' / mod
        manifest = (meta / 'plugin.json').read_text()
        (helpers / mod / 'plugin.json').write_text(manifest.replace('@VERSION@', version))
    shutil.copytree(SELF.parents[1] / 'plugins' / plugin / 'kinds', helpers / plugin / 'kinds')
    shutil.copy2(a.xray, WORK / 'xray')
    note('xray', sha256=hashlib.sha256((WORK / 'xray').read_bytes()).hexdigest())
    shutil.copy2(SELF, WORK / 'fixture.py')
    os.chdir(WORK)
    for d in ('/tmp','/var','/etc'):
        run('mount', '-t', 'tmpfs', 'tmpfs', d)
    Path('/var/run').symlink_to('/run')
    Path('/etc/mtab').symlink_to('/proc/mounts')
    run('mount', '-t', 'sysfs', '-o', 'ro', 'sysfs', '/sys')
    etc = Path('/etc/steer')
    etc.mkdir()
    state = Path('/var/lib/steer')
    state.mkdir(parents=True)
    run('ip', 'link', 'set', 'lo', 'up')
    for name, dev, prefix in [('lan','br-lan','10.17.0'),('peer','underlay','192.0.2')]:
        run('ip', 'netns', 'add', name)
        run('ip', 'link', 'add', dev, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
        run('ip', 'addr', 'add', prefix + '.1/24', 'dev', dev)
        run('ip', 'link', 'set', dev, 'up')
        run('ip', '-n', name, 'addr', 'add', prefix + '.2/24', 'dev', 'eth0')
        for iface in ('lo','eth0'):
            run('ip', '-n', name, 'link', 'set', iface, 'up')
    for addr in (*PROBES, TARGET):
        run(*PEER, 'ip', 'addr', 'add', addr + '/32', 'dev', 'lo')
    run(*PEER, 'ip', 'route', 'add', '10.17.0.0/24', 'via', '192.0.2.1')
    run(*PEER, 'nft', '-f', '-', input=(b'table inet guard { chain input { type filter hook input '
                                         b'priority -100; policy accept; iifname != "lo" tcp dport 80 '
                                         b'counter reject with tcp reset;\n}\n}\n'))
    run(*LAN, 'ip', 'route', 'add', TARGET + '/32', 'via', '10.17.0.1')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    proto = a.protocol
    settings = {'decryption': 'none', 'clients': [{'id': UUID}]} if proto == 'vless' else {'auth': 'noauth'}
    (WORK / 'x.json').write_text(json.dumps({
        'log': {'access': str(LOG / 'access.log')},
        'inbounds': [{'listen': NODE, 'port': 10443, 'protocol': proto, 'settings': settings}],
        'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow'}]}}],
    }))
    launch('xray', [*PEER, WORK / 'xray', 'run', '-c', WORK / 'x.json'])
    wait('peer listening', lambda: run(*PEER, 'ss', '-Hln4t', 'sport = :10443', capture_output=True).stdout)
    def mode(v):
        (WORK / 'next').write_text(v)
        (WORK / 'next').replace(WORK / 'mode')
    mode('hold')
    launch('origin', [*PEER, sys.executable, '-Bu', WORK / 'fixture.py', '--origin'])
    wait('origin listening', lambda: run(*PEER, 'ss', '-Hln4t', 'sport = :80', capture_output=True).stdout)
    url = f'http://{TARGET}/body'
    curl = ['curl', '-q', '--noproxy', '*', '--max-time', '4', '-fsS']
    # The production redirection checks FIB daddr type before NAT; make the private
    # target routable in main, but its peer ingress guard forbids plaintext delivery.
    run('ip', 'route', 'add', TARGET + '/32', 'via', NODE)
    direct = sp.run([*LAN, *curl, url], capture_output=True)
    require(direct.returncode == 7 and (not direct.stdout), (direct.returncode, direct.stderr))
    guard = run(*PEER, 'nft', 'list', 'chain', 'inet', 'guard', 'input', capture_output=True).stdout
    require(re.search(b'counter packets [1-9]', guard), 'direct control missed the guard')
    uri = f'vless://{UUID}@{NODE}:10443?security=none&type=tcp' if proto == 'vless' else f'socks5://{NODE}:10443'
    (etc/'sub').write_text(uri+'#named\n')
    (etc / 'targets').write_text(TARGET + '/32\n')
    nodes = '' if a.auto else 'nodes: [0], '
    (etc / 'spec.yaml').write_text('''version: 2
lan: { devices: [br-lan] }
lists: { targets: { prefixes_file: /etc/steer/targets } }
outputs:
  path: { kind: tunnel, protocol: %s, subscription: /etc/steer/sub, %sinterval: 5 }
rules: [{ name: body, to: targets, out: path }]
''' % (proto, nodes))
    env = dict(os.environ, LD_LIBRARY_PATH=str(WORK), STEER_PLUGINS_ROOT=str(helpers), STEER_TUN_THREADS='1', STEER_TUN_SPARES='0')
    ctl = etc / 'steer.sock'
    trace = launch('daemon', ['strace', '-qq', '-y', '-s', '16384', '-e', 'trace=read', '-o',
                   LOG / 'reads', exe, 'daemon', '--watch', '--supervise', '--apply', '--spec',
                   etc / 'spec.yaml', '--state-dir', state, '--socket', ctl], env=env)
    def child(pid, file):
        for p in Path(f'/proc/{pid}/task/{pid}/children').read_text().split():
            try:
                proc = Path('/proc', p)
                if (proc / 'exe').resolve(strict=True) == file and (
                        file != helper or b'\0path\0' in (proc / 'cmdline').read_bytes()):
                    return int(p)
            except FileNotFoundError:
                pass
    daemon = wait('daemon', lambda: child(trace.pid, exe))
    pid = wait('helper', lambda: child(daemon, helper))
    pipe = os.readlink(f'/proc/{pid}/fd/3')
    folder = state / 'plugin' / plugin
    conf = json.loads((folder / 'path.json').read_text())
    dev = conf['output']['device']
    (LOG / 'conf.json').write_text(json.dumps(conf))
    require(conf['output']['keys'].get('nodes', []) == ([] if a.auto else [0]), conf['output']['keys'])
    def events():
        # Read the same child's actual pipe at the consumer, not just the CLI (which omits watch).
        pattern = r'read\(\d+<' + re.escape(pipe) + r'>, ("(?:\\.|[^"\\])*"), \d+\)\s+= (\d+)'
        data = bytearray()
        for literal,n in re.findall(pattern,(LOG/'reads').read_text(errors='replace')):
            b = ast.literal_eval('b' + literal)
            require(len(b) == int(n), 'truncated trace')
            data.extend(b)
        return [json.loads(line) for line in data.split(b'\n')[:-1]]
    def health():
        return [e for e in events() if e['ev'] in ('up', 'down')]
    def info():
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(3)
            s.connect(str(ctl))
            s.sendall(b'helper path\n')
            s.shutdown(socket.SHUT_WR)
            with s.makefile('rb') as f:
                r = json.loads(f.readline())
        require(r['code'] == 0, r)
        return json.loads(r['stdout'])
    def status():
        try:
            return json.loads((folder / 'path.status.json').read_text())
        except FileNotFoundError:
            return {}  # first event and first atomic rename are not one operation
    def probes():
        return (LOG / 'origin.log').read_text().count('probe ')
    def fetch():
        cmd = ['nft', 'list', 'map', 'inet', 'steer', 'tcp_redir']
        wait('daemon redirect map', lambda: b': 9480' in sp.run(cmd, capture_output=True).stdout)
        def accepts():
            return (LOG / 'access.log').read_text().count(' accepted tcp:' + TARGET + ':80')
        old = accepts()
        response = sp.run([*LAN, *curl, '-w', '%{http_code}', url], capture_output=True, timeout=8)
        if response.returncode:
            for i,cmd in enumerate((['ip','route','list','table','all'],['ip','rule'],['ss','-lnt'],['nft','list','ruleset'])):
                (LOG / f'failed-{i}.log').write_bytes(run(*cmd, capture_output=True).stdout)
            raise RuntimeError(f'LAN GET: {response.returncode}: {response.stderr}')
        reply = response.stdout
        require(reply == BODY + b'200', 'bad HTTP status, length or content')
        wait('exactly one proxy GET', lambda: accepts() == old + 1)
        note('LAN GET', size=len(BODY), sha256=hashlib.sha256(reply[:-3]).hexdigest())
    wait('first probe at target', probes)
    up = {'ev': 'up', 'dev': dev, 'watch': 1}
    if a.auto:
        require(dev not in dict(socket.if_nameindex()).values() and (not health()), 'auto bypassed initial selection')
    else:
        require(dev in dict(socket.if_nameindex()).values(), 'TUN missing')
        wait('consumer read hello', lambda: any(e['ev'] == 'hello' for e in events()))
        observed = health()
        st = info()
        snap = wait('first atomic status snapshot', status)
        note('held', tun=dev, pid=pid, events=observed, helper=st, status=snap)
        require(not observed and not st['up'] and not snap['up'] and not snap['active']
                and snap.get('health_pending') is True,
                'premature helper health before target byte')
        fetch()
        require(not health() and (not info()['up']) and (not status()['up']), 'traffic was mistaken for a probe')
        require([e for e in events() if e['ev'] == 'pool-device'] == [{'ev': 'pool-device', 'dev': dev}], events())
    initial = []
    def reject_and_recover(prior):
        def refused():
            return (LOG / 'origin.log').read_text().count('refused ')

        # VLESS tries two destinations per failed probe, SOCKS one. Hold the next
        # attempt in the confirmation round: a single failed probe isn't down.
        start = refused()
        mode('deny')
        wait('first failed probe', lambda: refused() == start + (2 if proto == 'vless' else 1))
        previous = probes()
        mode('hold')
        wait('confirmation probe', lambda: probes() > previous)
        require(health() == prior, health())
        mode('deny')
        def is_down():
            verdict = health()
            snap = status()
            return (len(verdict) == len(prior) + 1 and verdict[:-1] == prior
                    and verdict[-1]['ev'] == 'down' and verdict[-1].get('why')
                    and snap.get('up') is False and 'health_pending' not in snap and not info()['up'])
        wait('confirmed down', is_down, 25)
        failed = health()
        mode('hold')
        previous = probes()
        wait('recovery probe at target', lambda: probes() > previous, 38)
        require(health() == failed, health())
        return failed

    def prove_up(prior):
        mode('open')
        def confirmed():
            snap = status()
            return (health() == prior + [up] and snap.get('up') is True
                    and 'health_pending' not in snap and info()['up'])
        wait('validated up', confirmed)
        fetch()

    if a.initial_down:
        initial = reject_and_recover([])
    prove_up(initial)
    if not a.auto and not a.initial_down:
        initial = reject_and_recover([up])
        prove_up(initial)
    if a.auto:
        require(not [e for e in events() if e['ev'] == 'pool-device'], events())
    n = probes()
    wait('successful follow-up probe', lambda: probes() > n, 10)
    time.sleep(0.15)
    require(child(daemon, helper) == pid and info()['restarts'] == 0 and (health() == initial + [up]), health())
    require(sum(e['ev'] == 'pool-device' for e in events()) == int(not a.auto), 'duplicate device event')
    note('PASS', health=health(), pid=pid)


if __name__ == '__main__':
    if sys.argv[1:] == ['--origin']:
        origin()
        sys.exit(0)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('pkg', type=Path)
    p.add_argument('xray', type=Path)
    p.add_argument('protocol', choices=['vless', 'socks'])
    g = p.add_mutually_exclusive_group()
    g.add_argument('--auto', action='store_true')
    g.add_argument('--initial-down', action='store_true')
    a = p.parse_args()
    require(len(os.sched_getaffinity(0)) <= 2, 'pin to at most two CPUs')
    a.pkg = a.pkg.resolve()
    a.xray = a.xray.resolve()
    ns = [os.readlink('/proc/self/ns/' + k) for k in ('net', 'mnt', 'pid')]
    if 'POOL_WATCH_PRIVATE' not in os.environ:
        logs = tempfile.mkdtemp(prefix='pool-watch-', dir=os.environ.get('TMPDIR', '/tmp'))
        print('logs:', logs, flush=True)
        cmd = ['unshare', '--net', '--mount', '--pid', '--fork', '--kill-child', '--mount-proc',
               '--propagation', 'private', sys.executable, '-B', SELF, *sys.argv[1:]]
        os.execvpe('unshare', cmd, {'PATH': os.environ['PATH'], 'LC_ALL': 'C',
                                    'POOL_WATCH_PRIVATE': json.dumps([ns, logs])})
    old, a.logs = json.loads(os.environ['POOL_WATCH_PRIVATE'])
    require(os.getpid() == 1 and all(i != j for i, j in zip(old, ns))
            and socket.if_nameindex() == [(1, 'lo')], 'refusing non-private namespaces')
    note('fixture', cpus=sorted(os.sched_getaffinity(0)), protocol=a.protocol)
    for sig in (signal.SIGTERM,signal.SIGINT):
        signal.signal(sig, lambda n, _: sys.exit(128 + n))
    gate(a)
