#!/usr/bin/env python3
"""Linux root integration gate. PKG XRAY {vless,socks} [--auto|--initial-down].
Also: --down-data {drop,direct} [--second-retry]: measure the real all-down LAN path.
Opt-in: --race-launch {allow,deny,ordinary,limit,term} (native C compiler for the helper-only interposer).
Supervised native packages, private LAN and peer netns; only the real proxy can reach either origin.
VLESS checks target-only degradation separately from router-to-relay TCP refusal.
Pin to any one or two available CPUs. No external peers/downloads. Keeps logs on error as well as success.
"""
import argparse
import ast
import hashlib
import http.server
import json
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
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
TARGET = '203.0.113.7'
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
                if (WORK/'body-denied').exists():
                    print('body refused', flush=True)
                    return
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


def refuse_nodes(node, count):
    # Refuse router-to-relay SYNs before Xray, not requests at the HTTP origin.
    # The independent peer-side control still accesses the same relay over lo.
    counters = ''.join(f' counter node{i} {{}}\n' for i in range(count))
    rules = ''.join(f' iifname "eth0" ip daddr {node} tcp dport {10443+i} '
                    f'tcp flags & (syn | ack) == syn counter name node{i} reject with tcp reset;\n'
                    for i in range(count))
    run(*PEER, 'nft', '-f', '-', input=(f'table inet node_fault {{\n{counters}'
        f' chain input {{ type filter hook input priority -100; policy accept;\n{rules} }}\n}}\n').encode())


def node_refusals(count):
    data = run(*PEER, 'nft', '-j', 'list', 'counters', 'table', 'inet', 'node_fault', capture_output=True)
    counters = {c['name']: c.get('packets', 0) for item in json.loads(data.stdout)['nftables']
                if (c := item.get('counter'))}
    return [counters[f'node{i}'] for i in range(count)]


def restore_nodes():
    run(*PEER, 'nft', 'delete', 'table', 'inet', 'node_fault')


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
    if a.race_launch:
        root = SELF.parents[1]
        inc = run('sh', '-ec', '. build/sources.sh; profile_var INC_DIRS', cwd=root,
                  capture_output=True, text=True).stdout.split()
        run('cc', '-shared', '-fPIC', '-O2', '-Wall', '-Wextra', '-Werror', *['-I'+i for i in inc],
            SELF.with_name('pool-race-launch-fault.c'), '-o', WORK/'fault.so', '-ldl', '-pthread', cwd=root)
    version = (SELF.parents[1] / 'VERSION').read_text().strip()
    for mod in (plugin, 'net1'):
        meta = SELF.parents[1] / 'plugins' / mod
        manifest = (meta / 'plugin.json').read_text()
        if a.race_launch and mod == plugin:
            meta_json = json.loads(manifest)
            target, = [k['helper'] for k in meta_json['steer']['kinds'] if k['name'] == 'tunnel:' + a.protocol]
            target.setdefault('env', {}).update(LD_PRELOAD=str(WORK/'fault.so'), POOL_RACE_TEST=a.race_launch)
            manifest = json.dumps(meta_json)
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
    # Xray's independent plaintext VLESS client only permits a private relay address.
    underlay = '10.83.0' if a.down_data else '192.0.2'
    node = underlay + '.2'
    for name, dev, prefix in [('lan','br-lan','10.17.0'),('peer','underlay',underlay)]:
        run('ip', 'netns', 'add', name)
        run('ip', 'link', 'add', dev, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
        run('ip', 'addr', 'add', prefix + '.1/24', 'dev', dev)
        run('ip', 'link', 'set', dev, 'up')
        run('ip', '-n', name, 'addr', 'add', prefix + '.2/24', 'dev', 'eth0')
        for iface in ('lo','eth0'):
            run('ip', '-n', name, 'link', 'set', iface, 'up')
    for addr in (*PROBES, TARGET):
        run(*PEER, 'ip', 'addr', 'add', addr + '/32', 'dev', 'lo')
    run(*PEER, 'ip', 'route', 'add', '10.17.0.0/24', 'via', underlay+'.1')
    run(*PEER, 'nft', '-f', '-', input=(b'table inet guard { chain input { type filter hook input '
                                         b'priority -100; policy accept; iifname != "lo" tcp dport 80 '
                                         b'counter reject with tcp reset;\n}\n}\n'))
    run(*LAN, 'ip', 'route', 'add', TARGET + '/32', 'via', '10.17.0.1')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')
    proto = a.protocol
    settings = {'decryption': 'none', 'clients': [{'id': UUID}]} if proto == 'vless' else {'auth': 'noauth'}
    (WORK / 'x.json').write_text(json.dumps({
        'log': {'access': str(LOG / 'access.log')},
        'inbounds': [{'tag': f'node-{i}', 'listen': node, 'port': 10443 + i, 'protocol': proto,
                      'settings': settings} for i in range(3 if a.down_data else 1)],
        'outbounds': [{'tag': 'origin', 'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow'}]}}],
    }))
    launch('xray', [*PEER, WORK / 'xray', 'run', '-c', WORK / 'x.json'])
    wait('peer listening', lambda: run(*PEER, 'ss', '-Hln4t', 'sport = :10443', capture_output=True).stdout)
    def mode(v):
        (WORK / 'next').write_text(v)
        (WORK / 'next').replace(WORK / 'mode')
    mode('open' if a.down_data else 'hold')
    launch('origin', [*PEER, sys.executable, '-Bu', WORK / 'fixture.py', '--origin'])
    wait('origin listening', lambda: run(*PEER, 'ss', '-Hln4t', 'sport = :80', capture_output=True).stdout)
    url = f'http://{TARGET}/body'
    curl = ['curl', '-q', '--noproxy', '*', '--max-time', '4', '-fsS']
    # The production redirection checks FIB daddr type before NAT; make the private
    # target routable in main, but its peer ingress guard forbids plaintext delivery.
    run('ip', 'route', 'add', TARGET + '/32', 'via', node)
    direct = sp.run([*LAN, *curl, url], capture_output=True)
    require(direct.returncode == 7 and (not direct.stdout), (direct.returncode, direct.stderr))
    guard = run(*PEER, 'nft', 'list', 'chain', 'inet', 'guard', 'input', capture_output=True).stdout
    require(re.search(b'counter packets [1-9]', guard), 'direct control missed the guard')
    uri = f'vless://{UUID}@{node}:10443?security=none&type=tcp' if proto == 'vless' else f'socks5://{node}:10443'
    sub = uri + '#named\n'
    if a.down_data:
        sub += uri.replace(':10443', ':10444') + '#second\n' + uri.replace(':10443', ':10445') + '#reserve\n'
    if a.race_launch:
        # Only 10443 listens: live second (or live third, beyond the inline budget).
        ports = [10442,10441,10443,10450,10451,10452,10453,10454,10455] if a.race_launch == 'limit' else [10442,10443]
        sub = ''.join(uri.replace(':10443', ':'+str(port)) + f'#pick-{i}\n' for i,port in enumerate(ports))
    (etc/'sub').write_text(sub)
    (etc / 'targets').write_text(TARGET + '/32\n')
    nodes = '' if a.auto else 'nodes: [0], '
    if a.down_data:
        nodes = f'nodes: [0, 1, 2], active: 2, on_fail: {a.down_data}, '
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
    require(conf['output']['keys'].get('nodes', []) == ([] if a.auto else ([0, 1, 2] if a.down_data else [0])), conf['output']['keys'])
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

    def prove_target_degradation():
        snap = status()
        active = snap['active']
        prior = health()
        def refusals():
            lines = (LOG/'origin.log').read_text().splitlines()
            return [lines.count(f'refused {ip}') for ip in PROBES]
        before = refusals()
        mode('deny')
        def degraded():
            cur = status()
            require(cur.get('pid') == pid and cur.get('up') is True and cur.get('active') == active
                    and health() == prior and info()['up'], ('target-only failure changed health', cur))
            return (cur.get('target_unconfirmed_slots') == len(active)
                    and all(c - b >= 2 for c, b in zip(refusals(), before)))
        wait('both targets refused without losing any VLESS slot', degraded, 25)
        fetch()
        require(degraded(), 'target-only failure changed health during LAN GET')
        note('PASS target-only refusal', active=active, refusals=refusals())

    if a.down_data:
        exercise_down(a, node, pid, info, status, mode, probes, fetch, health, url, curl,
                      prove_target_degradation)
        return
    if a.race_launch:
        # Capture the daemon's event, not last_down *after* child exit (then it
        # legitimately describes exit status). Subscribe before releasing the race.
        launch('notices', [exe, 'ctl', '--socket', ctl, 'subscribe'], env=env)
        def notices():
            lines = (LOG/'notices.log').read_bytes().split(b'\n')[:-1]
            return [json.loads(line) for line in lines]
        wait('subscription acknowledged', lambda: any(e.get('cmd') == 'subscribe' and e.get('code') == 0 for e in notices()))
        (WORK/'race-pid.tmp').write_text(str(pid))
        (WORK/'race-pid.tmp').replace(WORK/'race-go')
        def marks(kind):
            rows = re.findall(rb'^RACE-'+kind+rb' (\d+) (\d+) (\d+)$', (LOG/'daemon.log').read_bytes(), re.M)
            require(all(int(p) == pid for p,_,_ in rows), 'injected into a different helper')
            return [(int(k),int(v)) for _,k,v in rows]
        def before_exit():
            wait('original race returned without a winner', lambda: marks(b'DONE') == [(0, 0)])
            require(child(daemon, helper) == pid and not health(), 'original PID already published or exited')
        def down(why):
            (WORK/'verdict-read').touch()
            h = wait('down from same helper pipe', health)
            require(h == [{'ev':'down', 'why':why}], h)
            # The pipe and the real daemon consumer must agree, byte for byte.
            observed = wait('consumer helper-down', lambda: [e['why'] for e in notices() if
                            e.get('ev') == 'helper-down' and e.get('out') == 'path' and e.get('helper') == plugin])
            require(observed[0] == why, observed)
            require(dev not in dict(socket.if_nameindex()).values(), 'unexpected TUN')
            return h
        if a.race_launch == 'limit':
            before_exit()
            require(marks(b'JOB') == [(1,1),(2,1),(3,1)] and marks(b'PROBE') == [(0,0),(1,0)]
                    and not probes() and not (LOG/'access.log').read_bytes(), 'wrong cap or relay usage')
            h = down(f'не удалось запустить проверку: проверены 2 из {len(ports)}')
            note('PASS limited', pid=pid, health=h); return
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
        # The default case checks optimistic LAN traffic while the first probe
        # is held. In the VLESS initial-down case leave no useful RX that could
        # confirm the pending slot when the held probe is released.
        if not (proto == 'vless' and a.initial_down):
            fetch()
        require(not health() and (not info()['up']) and (not status()['up']), 'traffic was mistaken for a probe')
        require([e for e in events() if e['ev'] == 'pool-device'] == [{'ev': 'pool-device', 'dev': dev}], events())
    if a.race_launch:
        rejected = int(a.race_launch != 'ordinary')
        require(marks(b'JOB') == [(1,rejected),(2,rejected)] and status().get('up') is False
                and not info()['up'] and not health(), 'incorrect faults or early UP')
        note('held', pid=pid, jobs=marks(b'JOB'), health=health())
        if a.race_launch == 'term':
            t = time.monotonic(); os.kill(pid, signal.SIGTERM)
            wait('original helper terminated', lambda: not Path(f'/proc/{pid}').exists(), 2)
            def retired():
                for fd in Path(f'/proc/{daemon}/fd').iterdir():
                    try:
                        if os.readlink(fd) == pipe:
                            return False
                    except FileNotFoundError:
                        pass
                return True
            wait('consumer closed original pipe', retired, 2)
            require(not health() and marks(b'PROBE') == [(0,0)] and marks(b'JOB') == [(1,1),(2,1)],
                    'terminated probe produced a verdict or fault escaped original PID')
            note('PASS SIGTERM', pid=pid, elapsed=time.monotonic()-t); return
        if a.race_launch in ('deny', 'ordinary'):
            mode('deny')
            before_exit()
            require(sorted(marks(b'PROBE')) == [(0,0),(1,0)] and probes() == (2 if proto == 'vless' else 1)
                    and sorted(marks(b'POISON')) == [(0,1),(1,1)], 'missing actual negative control')
            # Чужой текст причины журнал не повторяет: вместо него — отсылка к status.
            log = (LOG/'daemon.log').read_bytes()
            require(b'PRIVATE' not in log and b"see the reason in 'steer status'" in log, 'hostile reason in the log')
            h = down('ни один узел подписки не отвечает')
            note('PASS exhausted', pid=pid, health=h); return
    initial = []
    def reject_and_recover(prior):
        def refused():
            return (LOG / 'origin.log').read_text().count('refused ')

        if proto == 'vless':
            if not prior:
                # With no useful client RX, denial by the initial probe targets
                # leaves the explicit node pending, not confirmed up or down.
                mode('deny')
                def pending_degraded():
                    s = status()
                    if s.get('target_unconfirmed_slots') == 1:
                        return s
                snap = wait('initial VLESS target degradation', pending_degraded)
                require(snap.get('up') is False and snap.get('health_pending') is True
                        and not health() and not info()['up'], ('target denial resolved pending health', snap))
            refuse_nodes(node, 1)
        else:
            # SOCKS keeps the end-to-end contract. Hold the second refused
            # probe: the first one alone must not publish down.
            start = refused()
            mode('deny')
            wait('first failed probe', lambda: refused() == start + 1)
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
        if proto == 'vless':
            require(node_refusals(1)[0] > 0, 'down without a relay TCP refusal')
            restore_nodes()
        wait('recovery probe at target', lambda: probes() > previous, 38)
        require(health() == failed and status().get('up') is False and not info()['up'], health())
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
        if proto == 'vless':
            prove_target_degradation()
        initial = reject_and_recover([up])
        prove_up(initial)
    if a.auto:
        require(not [e for e in events() if e['ev'] == 'pool-device'], events())
    n = probes()
    wait('successful follow-up probe', lambda: probes() > n, 10)
    time.sleep(0.15)
    require(child(daemon, helper) == pid and info()['restarts'] == 0 and (health() == initial + [up]), health())
    require(sum(e['ev'] == 'pool-device' for e in events()) == int(not a.auto), 'duplicate device event')
    if a.race_launch:
        require(marks(b'PROBE') == [(0,0),(1,1)] and [v['index'] for v in status()['active']] == [1], status())
    note('PASS', health=health(), pid=pid)


def exercise_down(a, node, pid, info, status, mode, probes, fetch, health, url, curl,
                  prove_target_degradation):
    start = time.monotonic()
    out = json.loads((LOG/'conf.json').read_text())['output']
    vless = a.protocol == 'vless'

    def stamp(stage, **kw):
        note(stage, elapsed=round(time.monotonic() - start, 3), **kw)

    def down():
        s = status()
        return (s.get('pid') == pid and s.get('up') is False and s.get('active') == []
                and not s.get('health_pending') and not info()['up'])

    def accesses():
        return (LOG/'access.log').read_text().splitlines()

    def counts():
        if vless:
            return node_refusals(3)
        lines = accesses()
        return [sum(f'[node-{i} ' in line and any(f' accepted tcp:{ip}:80 ' in line for ip in PROBES)
                    for line in lines) for i in range(3)]

    def bodies():
        return [line for line in accesses() if f' accepted tcp:{TARGET}:80 ' in line]

    def refusals():
        return (LOG/'origin.log').read_text().count('refused ')

    def policy():
        # Same kernel queried by the daemon. A listening helper and an empty active list alone prove neither path.
        redir = run('nft', 'list', 'map', 'inet', 'steer', 'tcp_redir', capture_output=True, text=True).stdout
        route = sp.run(['ip', '-4', 'route', 'list', 'table', str(out['table'])], capture_output=True, text=True)
        require(route.returncode == 0 or 'FIB table does not exist' in route.stderr, route.stderr)
        rules = run('ip', '-N', '-4', 'rule', 'show', capture_output=True, text=True).stdout
        marked = any('fwmark ' in line and line.rstrip().endswith(f'lookup {out["table"]}') for line in rules.splitlines())
        bound = f': {out["tcp_port"]}' in redir
        if bound or (a.down_data == 'drop' and (not marked or 'blackhole default' not in route.stdout)):
            return
        if a.down_data == 'direct' and (marked or route.stdout.strip()):
            return
        return {'redir': redir, 'route': route.stdout, 'rules': rules}

    wait('two confirmed slots', lambda: len(status().get('active', [])) == 2 and info()['up'])
    fetch()
    first = status()
    occupied = [item['index'] for item in first['active']]
    require(first['slots'] == 2 and len(set(occupied)) == 2 and set(occupied) < {0, 1, 2}, first)
    old = occupied[0]
    stamp('healthy', pid=pid, snapshot=first)

    # Separate peer-side client to the exact same old inbound. Its success is ONLY a control;
    # it never uses the LAN path or changes its FIB/NAT. No default route or external server.
    server = {'address': node, 'port': 10443 + old}
    if a.protocol == 'vless':
        server['users'] = [{'id': UUID, 'encryption': 'none'}]
    key = 'vnext' if a.protocol == 'vless' else 'servers'
    cfg = WORK/'control.json'
    cfg.write_text(json.dumps({
        'inbounds': [{'listen': '127.0.0.1', 'port': 17890, 'protocol': 'socks', 'settings': {'auth': 'noauth'}}],
        'outbounds': [{'protocol': a.protocol, 'settings': {key: [server]}}],
    }))
    launch('control-client', [*PEER, WORK/'xray', 'run', '-c', cfg])
    wait('control client listening', lambda: run(*PEER, 'ss', '-Hln4t', 'sport = :17890', capture_output=True).stdout)

    def control():
        return sp.run([*PEER, 'curl', '-q', '--noproxy', '', '--socks5', '127.0.0.1:17890',
                       '--max-time', '3', '-fsS', url], capture_output=True, timeout=5)

    if vless:
        prove_target_degradation()
        refuse_nodes(node, 3)
        before = [0] * 3
    else:
        before = counts()
    (WORK/'body-denied').touch()
    mode('deny')
    failed = control()
    require(failed.returncode and not failed.stdout and 'body refused' in (LOG/'origin.log').read_text(),
            'old relay negative control did not reach a silent target')
    wait('two confirmed down slots', down, 35)
    verdicts = health()
    require([e['ev'] for e in verdicts] == ['up', 'down'] and verdicts[0].get('watch') == 1, verdicts)
    def observed_refusals(snapshot, targets_before, expected, all_attempts=False):
        attempts = [v - b for v, b in zip(counts(), snapshot)]
        if (all(v >= n for v, n in zip(attempts, expected))
                and (vless or refusals() >= targets_before + sum(attempts if all_attempts else expected))):
            return attempts

    attempts = wait('each relay refused at least one probe',
                    lambda: observed_refusals(before, 0, [1] * 3, all_attempts=True))
    stamp('down', attempts=attempts, status=status(), events=verdicts)
    if a.second_retry:
        after_failure, refused = counts(), refusals()
        # Each of the two dead slots retries its OWN old node plus the shared reserve. One reserve
        # attempt is not a full failed round; its second in-flight attempt would fake an early wake.
        need = [1 if i in occupied else 2 for i in range(3)]
        wait('both retry races refused', lambda: observed_refusals(after_failure, refused, need), 35)
    applied = wait('converged on_fail', policy)
    require(down(), 'not down after failed rounds')
    n = probes()
    listener = run('ss', '-Hlntp', f'sport = :{out["tcp_port"]}', capture_output=True, text=True).stdout
    require(f'pid={pid},' in listener, 'expected the same live helper to own the local TCP listener')
    stamp('failed-round', probes=n, attempts=[v-b for v, b in zip(counts(), before)], policy=applied, listener=listener)

    before_control = len(bodies())
    mode('hold')  # the next ordinary probe can connect, but cannot obtain target bytes yet
    (WORK/'body-denied').unlink()
    sent = time.monotonic()
    r = control()
    require(r.returncode == 0 and r.stdout == BODY, ('independent old relay GET', r.stderr))
    got_body = time.monotonic()
    wait('independent verified inbound', lambda: len(bodies()) == before_control + 1)
    require(f'[node-{old} ' in bodies()[-1], 'wrong relay')
    require(down() and probes() == n, 'inconclusive: restoration raced a retry')
    stamp('old relay carries new GET', inbound=bodies()[-1], size=len(r.stdout), sha256=hashlib.sha256(r.stdout).hexdigest())

    def held_retry():
        wait('ordinary retry reaches held target', lambda: probes() > n, 36)
        require(down() and health() == verdicts, 'connect or held probe changed verdict')
        return time.monotonic()

    if vless:
        # Open the relay before testing LAN policy, so the TCP fault cannot
        # hide a leaked LAN GET. With quick retries don't race a 1–2 s window:
        # hold target bytes and prove that the pool stays down despite a retry.
        restore_nodes()
        retry = held_retry()
    if a.down_data == 'direct':
        # Permit plaintext at the peer only now. A real, successful fail-open GET isn't a pool payload.
        run(*PEER, 'nft', 'insert', 'rule', 'inet', 'guard', 'input', 'iifname', 'eth0', 'ip', 'daddr', TARGET,
            'tcp', 'dport', '80', 'counter', 'accept')
    before_lan = len(bodies())
    with ThreadPoolExecutor(max_workers=4) as clients:
        jobs = [clients.submit(sp.run, [*LAN, *curl, url], capture_output=True, timeout=6) for _ in range(4)]
        replies = [job.result() for job in jobs]
    for r in replies:
        ok = (r.returncode != 0 and not r.stdout) if a.down_data == 'drop' else (r.returncode == 0 and r.stdout == BODY)
        require(ok, ('down LAN GET', r.returncode, len(r.stdout), r.stderr))
    stamp('new LAN requests', rc=[r.returncode for r in replies], sizes=[len(r.stdout) for r in replies],
          xray_accepts=len(bodies()) - before_lan)
    require(len(bodies()) == before_lan and down(), 'LAN reached pool or falsely announced up')
    if not vless:
        require(probes() == n, 'inconclusive: LAN requests overlapped a retry')
        retry = held_retry()
    require(down() and health() == verdicts and len(bodies()) == before_lan, 'connect or held probe changed verdict')
    mode('open')
    wait('verified up', lambda: status().get('up') and info()['up'])
    up_at = time.monotonic()
    fetch()  # new LAN GET, verified bytes and one relay accept, not the independent peer control
    h = health()
    require(info()['restarts'] == 0 and status()['pid'] == pid and h[:-1] == verdicts
            and h[-1]['ev'] == 'up' and h[-1].get('watch') == 1, 'unexpected restart or health')
    # Remaining wait from a real response, not the nominal duration of a dead-slot timer or an SLA.
    stamp('PASS all-down path', body_to_probe_s=round(retry - got_body, 3), body_to_up_s=round(up_at - got_body, 3),
          body_to_lan_ok_s=round(time.monotonic() - got_body, 3), control_get_s=round(got_body - sent, 3), pid=pid, events=h)

if __name__ == '__main__':
    if sys.argv[1:] == ['--origin']:
        origin()
        sys.exit(0)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('pkg', type=Path)
    p.add_argument('xray', type=Path)
    p.add_argument('protocol', choices=['vless', 'socks'])
    g = p.add_mutually_exclusive_group()
    g.add_argument('--down-data', choices=['drop', 'direct'], help='measure the supervised all-down datapath with this on_fail')
    p.add_argument('--second-retry', action='store_true', help='also fail the first rescan of both slots')
    g.add_argument('--race-launch', choices=['allow','deny','ordinary','limit','term'])
    g.add_argument('--auto', action='store_true')
    g.add_argument('--initial-down', action='store_true')
    a = p.parse_args()
    if a.race_launch:
        a.auto = True
    if a.second_retry and not a.down_data:
        p.error('--second-retry requires --down-data')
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
