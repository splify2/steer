#!/usr/bin/env python3
"""Offline packaged VLESS pool test: python3 tests/vless-active-netns.py PACKAGE XRAY.

Needs Linux private mount/net/PID namespaces, TUN, nft, iproute2 and Python 3.
Tests node identities and publications, not concurrent user streams or WAN speed.
"""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time


N, BASE, ADDR = 70, 18000, '10.77.0.1'
UUID = '8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124'
PEER = ['ip', 'netns', 'exec', 'relay']


def inner(pkg, xray, logs, baseline):
    def run(*cmd, **kw):
        return sp.run(cmd, check=True, timeout=10, **kw)

    processes = []

    def start(name, cmd, **kw):
        with (logs / (name + '.log')).open('wb') as log:
            p = sp.Popen(cmd, stdout=log, stderr=log, **kw)
        processes.append((name, p))
        return p

    def wait(label, fn, seconds=30):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for name, p in processes:
                if p.poll() is not None:
                    raise RuntimeError(f'{name} exited with {p.returncode}')
            result = fn()
            if result:
                return result
            time.sleep(.025)
        raise RuntimeError(f'timeout: {label}; logs: {logs}')

    run('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'netns', 'add', 'relay')
    run('ip', 'link', 'add', 'cl0', 'type', 'veth', 'peer', 'name', 'sv0', 'netns', 'relay')
    run('ip', 'addr', 'add', '10.77.0.2/30', 'dev', 'cl0')
    run('ip', 'link', 'set', 'cl0', 'up')
    run(*PEER, 'ip', 'addr', 'add', ADDR + '/30', 'dev', 'sv0')
    for dev in ('lo', 'sv0'):
        run(*PEER, 'ip', 'link', 'set', dev, 'up')
    for target in ('1.1.1.1', '8.8.8.8'):
        run(*PEER, 'ip', 'addr', 'add', target + '/32', 'dev', 'lo')
        if sp.run(['ip', 'route', 'get', target], capture_output=True).returncode == 0:
            raise RuntimeError('probe destination reachable without the relay')
    origin = Path('/run/origin')
    origin.mkdir()
    start('origin', [*PEER, sys.executable, '-Bu', '-m', 'http.server', '80', '--directory', origin])
    access = logs / 'access.log'
    config = logs / 'xray.json'
    config.write_text(json.dumps({
        'log': {'loglevel': 'warning', 'access': str(access)},
        'inbounds': [{'tag': f'node-{i}', 'listen': ADDR, 'port': BASE + i, 'protocol': 'vless',
                      'settings': {'decryption': 'none', 'clients': [{'id': UUID}]}}
                     for i in range(N + 1)],
        'outbounds': [{'tag': 'origin', 'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow'}]}}]}))
    start('xray', [*PEER, xray, 'run', '-c', config], env={**os.environ, 'GOMAXPROCS': '2'})
    want_ports = {str(BASE + i) for i in range(N + 1)} | {'80'}
    wait('all Xray listeners and origin',
         lambda: want_ports <= {l.split()[3].rsplit(':', 1)[-1] for l in
                                run(*PEER, 'ss', '-Hln4t', capture_output=True, text=True).stdout.splitlines()})
    run('nft', '-f', '-', input=(f'table ip gate {{ set off {{ type inet_service; elements = {{ {BASE+N} }}; }}\n'
                                    f'chain output {{ type filter hook output priority -100; ip daddr {ADDR} '
                                    f'tcp dport @off reject with tcp reset; }}\n}}\n').encode())
    sub = Path('/run/sub')
    sub.write_text(''.join(f'vless://{UUID}@{ADDR}:{BASE+i}?security=none&type=tcp#relay-{i}\n'
                           for i in range(N + 1)))
    conf = logs / 'vl.json'
    conf.write_text(json.dumps({
        'api': '1.5', 'plugin': {'id': 'vless', 'version': 'fixture'},
        'output': {'name': 'vl', 'kind': 'tunnel:vless', 'device': 'vl',
                   'keys': {'subscription': str(sub), 'nodes': list(range(N + 1)), 'active': N, 'interval': 2},
                   'mark': '0x00100000', 'mark_mask': '0x0ff00000', 'table': 100, 'sock_mark': '0',
                   'sock_mark_required': False, 'ipv6': False, 'tcp_port': 9480}, 'paths': {'plugin_state': '/run'}}))
    rd, wr = os.pipe()
    os.set_blocking(rd, False)
    helper = start('vless', [pkg / 'plugins/vless/bin/vless', 'vless', 'vl', '--conf', conf],
                   pass_fds=(wr,), env={**os.environ, 'LD_LIBRARY_PATH': str(pkg),
                                       'STEER_TUN_THREADS': '1', 'STEER_EVENT_FD': str(wr)})
    os.close(wr)
    buf, active, health = bytearray(), [], []
    path = Path('/run/vl.status.json')

    def observe(label, expected):
        try:
            while True:
                part = os.read(rd, 65536)
                if not part:
                    raise RuntimeError('unexpected EOF on helper event pipe')
                buf.extend(part)
        except BlockingIOError:
            pass
        while b'\n' in buf:
            line, _, rest = buf.partition(b'\n')
            buf[:] = rest
            with (logs / 'events.jsonl').open('ab') as log:
                log.write(line + b'\n')
            e = json.loads(line)
            if e['ev'] == 'active':
                ids = [int(x) for x in e['nodes'].split(',')] if e['nodes'] else []
                if not set(ids) <= set(range(N + 1)) or len(ids) != len(set(ids)) or len(ids) > N:
                    raise RuntimeError(f'invalid active list: {ids}')
                active.append(ids)
            if e['ev'] in ('up', 'down'):
                health.append(e['ev'])
                if e['ev'] == 'up' and e.get('watch') != 1:
                    raise RuntimeError('unconfirmed up')
            if 'down' in health:
                raise RuntimeError('healthy pool announced down')
        state = json.loads(path.read_text()) if path.exists() else {}
        if not active or not state.get('up') or not state.get('active'):
            return
        items = state['active']
        ids = [x['index'] for x in items]
        published = 64 if baseline else N
        if (len(ids) != published or not set(ids) <= expected or active[-1] != ids
                or (not baseline and set(ids) != expected)):
            return
        verdicts = [d.get('verdict') for d in state['diag'] if d.get('id') == 'nodes']
        if (state['pid'] != helper.pid or state['slots'] != N or state['want'] != N or health != ['up']
                or [x['name'] for x in items] != [f'relay-{i}' for i in ids]
                or (not baseline and verdicts != ['ok'])):
            raise RuntimeError(f'inconsistent complete state: {state}')
        # Every ID must have carried an actual request to a probe target at the independent Xray.
        used = Counter(int(i) for i in re.findall(
            r'accepted tcp:(?:1\.1\.1\.1|8\.8\.8\.8):80 \[node-(\d+) (?:>>|->) origin\]', access.read_text()))
        # A transient 64-item snapshot during startup is not evidence of a historical cap.
        if any(used[i] < (2 if baseline else 1) for i in expected):
            return
        (logs / (label + '.json')).write_text(json.dumps(state) + '\n')
        return ids

    initial = wait('70 independently probed IDs in file and event', lambda: observe('initial', set(range(N))))
    if baseline:
        print(f'BASELINE: all {N} Xray inbounds accepted; old file and event only report {len(initial)}', flush=True)
        return
    last = initial[-1]
    run('nft', '-f', '-', input=(f'add element ip gate off {{ {BASE+last} }}\n'
                                  f'delete element ip gate off {{ {BASE+N} }}\n').encode())
    final = wait('tail replaced in file and event', lambda: observe('replaced', set(initial[:-1]) | {N}), 50)
    if final != initial[:-1] + [N]:
        raise RuntimeError('slots other than the failed tail moved')
    print(f'PASS: {N} distinct Xray inbounds; slot {N-1}: {last} -> {N}; '
          f'other {N-1} unchanged; file and event agree, health={health}', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pkg', type=Path)
    parser.add_argument('xray', type=Path)
    parser.add_argument('--baseline-64', action='store_true', help='require the historical truncation instead')
    args = parser.parse_args()
    pkg, xray = (p.resolve(strict=True) for p in (args.pkg, args.xray))
    ns = [os.readlink('/proc/self/ns/' + k) for k in ('net', 'mnt', 'pid')]
    if 'VLESS_ACTIVE_PARENT' not in os.environ:
        logs = tempfile.mkdtemp(prefix='vless-active-netns-')
        print('logs:', logs, flush=True)
        os.execvpe('unshare', ['unshare', '--net', '--mount', '--pid', '--fork', '--kill-child', '--mount-proc',
                               '--propagation', 'private', sys.executable, '-Bu', __file__, *sys.argv[1:]],
                   {'PATH': os.environ['PATH'], 'HOME': '/run', 'LC_ALL': 'C', 'VLESS_ACTIVE_PARENT': json.dumps([logs, *ns])})
    logs, net, mnt, pid = json.loads(os.environ['VLESS_ACTIVE_PARENT'])
    if os.getpid() != 1 or any(a == b for a, b in zip(ns, (net, mnt, pid))) or socket.if_nameindex() != [(1, 'lo')]:
        sys.exit('refusing to run outside fresh net/mount/PID namespaces')
    inner(pkg, xray, Path(logs), args.baseline_64)
