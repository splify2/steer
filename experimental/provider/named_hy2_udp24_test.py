#!/usr/bin/env python3
"""Opt-in Full SOCKS -> named HY2: check bytes, socket owners and process-wide budgets."""
import argparse
import contextlib
import copy
import json
import os
from pathlib import Path
import resource
import select
import signal
import socket
import subprocess
import tempfile
import time

from hy2_tcp_client_test import certificate
from hy2_udp_client_test import owned_udp
from managed_baseline import proc_stats
from named_hy2_terminal_test import config
from named_vless_capacity_test import soft_nofile
from prototype_hy2_outbound_test import cli_peer, closed_status, flow, peer_echo_sockets
from prototype_socks_outbound_test import original
from prototype_socks_udp_test import associate, packet
from prototype_test import control, core, free_port, roundtrip
from socks_loopback_test import server

OPT = ('--hy2-outbound-udp-flows', '24')
TLS = ('--named-vless-verified-tls',)


def udp(stack):
    s = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    s.bind(('127.0.0.1', 0)); s.settimeout(4)
    return s


def lane(stack, port):
    ctl, s, relay = associate(port)
    return stack.enter_context(ctl), stack.enter_context(s), relay


def ready(predicate):
    end = time.monotonic() + 10
    while not predicate():
        assert time.monotonic() < end, 'readiness/drain deadline'
        time.sleep(.015)


def state(path, clients, small, native, large, generations=1, revision=1, fd=None):
    expect = (clients, small, native, large, 0, 0, generations, revision, revision)
    end = time.monotonic() + 10
    while True:
        pid, s = closed_status(path)
        b = s['udpBudget']; stats = proc_stats(pid)
        assert (b['maxReceiveSlots'], b['maxPackets'], b['maxUploadBytes']) == (8, 64, 262144)
        assert s['maxSocksHy2UdpReceiveSlots'] == 24 and s['tcpClientLimit'] == 32
        actual = (s['activeClients'], s['socksHy2UdpReceiveSlots'], s['namedHy2UdpConnections'],
                  b['receiveSlots'], b['packets'], b['uploadBytes'], s['retainedGenerations'], s['revision'], s['generation'])
        # A transient overshoot is a failure even if cleanup later settles.
        assert all(0 <= v <= cap for v, cap in zip(actual[:6], (32, 24, 24, 8, 64, 262144))), actual
        if actual == expect and (fd is None or stats['fd'] == fd):
            return stats
        assert time.monotonic() < end, (actual, expect, stats, fd)
        time.sleep(.015)


def exchange(lanes, target, owner, not_owner, size):
    pending = {}; ports = set(); dest = target.getsockname()[1]
    for i, (_, s, relay) in enumerate(lanes):
        body = i.to_bytes(2, 'big') + os.urandom(size - 2)
        s.sendto(packet('127.0.0.1', dest, body), relay); pending[body] = s, relay
    for _ in lanes:
        body, addr = target.recvfrom(65535)
        assert body in pending and addr[1] not in ports
        assert owned_udp(owner, addr[1]) and not owned_udp(not_owner, addr[1])
        ports.add(addr[1]); s, relay = pending.pop(body)
        target.sendto(body[::-1], addr)
        assert s.recvfrom(65535) == (packet('127.0.0.1', dest, body[::-1]), relay)
    assert not pending


def quiet(l, target, wire=None):
    _, s, relay = l
    s.sendto(wire or packet('127.0.0.1', target.getsockname()[1], os.urandom(48)), relay)
    assert not select.select([s, target], [], [], .35)[0], 'unexpected origin packet or SOCKS reply'


def headroom(pid, lanes, targets, peer):
    # Queue four legal direct uploads before the owner can drain any. Separate
    # relay and origin sockets avoid hitting Linux's per-socket receive queue.
    arrivals = [(l, t, os.urandom(65000)) for l, t in zip(lanes[:4], targets[:4])]
    os.kill(pid, signal.SIGSTOP)
    try:
        ready(lambda: '(stopped)' in Path(f'/proc/{pid}/status').read_text().split('State:')[1].splitlines()[0])
        for (_, s, relay), t, body in arrivals:
            s.sendto(packet('127.0.0.1', t.getsockname()[1], body), relay)
    finally:
        os.kill(pid, signal.SIGCONT)
    for (_, s, relay), t, body in arrivals:
        observed, addr = t.recvfrom(65535)
        assert observed == body and owned_udp(pid, addr[1]) and not owned_udp(peer, addr[1])
        reply = os.urandom(64); t.sendto(reply, addr)
        assert s.recvfrom(1024) == (packet('127.0.0.1', t.getsockname()[1], reply), relay)


def smoke(binary, root, doc, env, peer, target, via, n):
    tcp_opt = ('--hy2-outbound-tcp-flows', str(n)) if n != 16 else ()
    with core(binary, root, doc, extra_env=env, extra_args=OPT+tcp_opt) as path:
        pid, s = closed_status(path); idle = state(path, 0, 0, 0, 0)
        assert s['hy2TcpFlowsPerOutbound'] == n and resource.prlimit(pid, resource.RLIMIT_NOFILE)[0] == 224
        with contextlib.ExitStack() as st:
            tcp_target = st.enter_context(server()); tcp = st.enter_context(flow(via, tcp_target))
            roundtrip(tcp); assert len(peer_echo_sockets(peer, tcp_target)) == 1
            ls = [lane(st, via) for _ in range(24)]
            state(path, 25, 0, 0, 0); exchange(ls, target, peer, pid, 1000)
            peak = state(path, 25, 24, 24, 0)
            extra = lane(st, via); quiet(extra, target); state(path, 26, 24, 24, 0)
            ctl, sock, _ = ls.pop(); ctl.close(); sock.close(); state(path, 25, 23, 23, 0)
            old = resource.prlimit(pid, resource.RLIMIT_NOFILE)
            try:
                resource.prlimit(pid, resource.RLIMIT_NOFILE, (0, old[1]))
                quiet(extra, target); exchange(ls, target, peer, pid, 48)
            finally:
                resource.prlimit(pid, resource.RLIMIT_NOFILE, old)
            state(path, 25, 23, 23, 0); ls.append(extra); exchange(ls, target, peer, pid, 1000)
            dest = target.getsockname()[1]; wire = packet('127.0.0.1', dest, b'fragment')
            for bad in (wire[:2]+b'\1'+wire[3:], packet('localhost', dest, b'domain'), packet('127.0.0.1', dest, bytes(1001))):
                quiet(ls[0], target, bad)
            # Valid preparation, then a late listener bind failure. The failed
            # candidate must not publish, leak FDs or steal live UDP slots.
            with socket.socket() as busy:
                busy.bind(('127.0.0.1', 0)); busy.listen()
                broken = copy.deepcopy(doc)
                broken['inbounds']['via']['listen']['port'] = busy.getsockname()[1]
                assert control(path, 'VALIDATE', broken)[0] == 200
                assert control(path, 'APPLY', broken, 1)[0] == 422
            assert control(path, 'GET')[1]['document'] == doc
            exchange(ls, target, peer, pid, 48); state(path, 25, 24, 24, 0, fd=peak['fd'])
            direct = doc['inbounds']['direct']['listen']['port']
            big = [lane(st, direct) for _ in range(7)]; origins = [udp(st) for _ in range(8)]
            for l, t in zip(big + big[:1], origins):
                exchange([l], t, pid, peer, 4096)
            mixed = state(path, 32, 24, 24, 8)
            headroom(pid, big, origins, peer); exchange(ls, target, peer, pid, 1000); roundtrip(tcp)
        drained = state(path, 0, 0, 0, 0, fd=idle['fd'])
        print(f'PASS {Path(binary).name} TCP{n}: 24x1000, N+1, replacement, failed open/Apply, 8 large + TCP, 4x65000; '
              f'FD/RSS(KiB) idle={idle} named={peak} mixed={mixed} drained={drained}', flush=True)


@contextlib.contextmanager
def forwarder(oracle, cfg, port):
    p = subprocess.Popen([oracle, '--disable-update-check', '-c', cfg, 'client'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        def listening():
            assert p.poll() is None, 'upstream HY2 client exited'
            return owned_udp(p.pid, port)
        ready(listening); yield
    finally:
        p.terminate()
        try: p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill(); p.wait(timeout=5)


def generations(args, root, doc, env, a, b_port, b, target, via, ca, crt, key):
    # Only the HY2 *ingress* target survives Apply. A retired SOCKS control
    # must close even when it selected the very same outbound in generation 1.
    with contextlib.ExitStack() as st:
        reserved = udp(st); ingress = reserved.getsockname()[1]; reserved.close()
        doc = copy.deepcopy(doc); doc['secrets'].update({k: {'kind': kind, 'source': 'env', 'name': var} for k, kind, var in
                                                         [('cert','certificate','STEER_TEST_CERT'), ('key','private_key','STEER_TEST_KEY')]})
        doc['inbounds']['hyin'] = {'plugin':'hysteria2:bundle', 'listen':{'address':'127.0.0.1','port':ingress},
            'flow':['stream','datagram'], 'options':{'principal_id':'alice','password':{'secret':'password'}},
            'transport':{'type':'quic'}, 'security':{'type':'tls','certificate':{'secret':'cert'},'private_key':{'secret':'key'}}}
        for out in ('direct', 'deny'): doc['outbounds'][out]['flow'] = ['stream', 'datagram']
        doc['routing']['rules'].append({'name':'old-udp','match':{'inbound':['hyin']},'outbound':'hy'})
        path = st.enter_context(core(args.core, root, doc, extra_env=dict(env, STEER_TEST_CERT=str(crt), STEER_TEST_KEY=str(key)), extra_args=OPT))
        pid, _ = closed_status(path); idle = state(path, 0, 0, 0, 0)
        reserved = udp(st); addr = reserved.getsockname(); reserved.close(); client = udp(st)
        cfg = root/'forward.yaml'; cfg.write_text(f"server: 127.0.0.1:{ingress}\nauth: {env['STEER_LAB_HY2_TOKEN']}\n"
            f"tls:\n  ca: {ca}\n  sni: localhost\nudpForwarding:\n  - listen: 127.0.0.1:{addr[1]}\n    remote: 127.0.0.1:{target.getsockname()[1]}\n")
        def old_exchange():
            body = os.urandom(64); client.sendto(body, addr); data, src = target.recvfrom(65535)
            assert data == body and owned_udp(a, src[1]) and not owned_udp(b, src[1]) and not owned_udp(pid, src[1])
            target.sendto(body[::-1], src); assert client.recvfrom(1024) == (body[::-1], addr)
        with forwarder(args.hysteria_cli, cfg, addr[1]):
            old_exchange(); old = lane(st, via); exchange([old], target, a, pid, 1000)
            state(path, 2, 1, 2, 1)
            new = copy.deepcopy(doc); new['outbounds']['hy']['endpoint']['port'] = b_port
            assert control(path, 'APPLY', new, 1)[0] == 200 and old[0].recv(1) == b''
            quiet(old, target); old_exchange()
            ls = [lane(st, via) for _ in range(24)]; exchange(ls[:23], target, b, pid, 1000); quiet(ls[-1], target)
            split = state(path, 25, 23, 24, 1, 2, 2); old_exchange()
        state(path, 24, 23, 23, 0, 1, 2); exchange(ls, target, b, pid, 1000); state(path, 24, 24, 24, 0, 1, 2)
        for ctl, sock, _ in ls: ctl.close(); sock.close()
        final = state(path, 0, 0, 0, 0, 1, 2, fd=idle['fd'])
        print(f'PASS Apply: retired SOCKS silent, 1 old HY2 via A + 23 via B; 24 via B after release; split={split} drained={final}', flush=True)


def run(args, root):
    ca, _, crt, key = certificate(root)
    env = {'STEER_LAB_HY2_TOKEN':'local-udp24', 'STEER_TEST_HY2_CA':str(ca)}
    with contextlib.ExitStack() as st:
        a_port, a = st.enter_context(cli_peer(args.hysteria_cli, crt, key, env, udp=True))
        b_port, b = st.enter_context(cli_peer(args.hysteria_cli, crt, key, env, udp=True))
        # Reserve via while config() allocates the independent direct listener.
        with socket.socket() as reserve:
            reserve.bind(('127.0.0.1',0)); via = reserve.getsockname()[1]; doc = config(via, a_port)
        for i in doc['inbounds'].values(): i['options']['udp_associate'] = True
        doc['outbounds']['hy'].update(flow=['stream','datagram'], variant='numeric-udp-1000')
        target = udp(st); seed = root/'seed.json'; seed.write_text(json.dumps(doc)); ctl = root/'absent.sock'
        subprocess.run([args.native_probe, str(a_port), ca, str(target.getsockname()[1]), 'udp24-account'],
                       env=dict(os.environ, **env), check=True, timeout=15)
        def reject(binary, flags, limit=224, message=b''):
            with soft_nofile(limit):
                p = subprocess.run([binary, '--config', seed, '--control', ctl, *flags], env=dict(os.environ, **env), capture_output=True, timeout=5)
            assert (p.returncode, p.stdout, p.stderr) == (2, b'', message) and not ctl.exists(), (flags, p)
        reject(args.nano, OPT); reject(args.tls_core, OPT+TLS); reject(args.tls_core, TLS+OPT)
        reject(args.core, OPT, 223, b'--hy2-outbound-udp-flows requires soft NOFILE >= 224\n')
        for flags in (OPT+OPT, OPT[:1], OPT[:1]+('16',), OPT+('--direct-tcp-clients','100'),
                      OPT+('--vless-outbound-tcp-flows','96'), OPT+('--allow-wg-stream-netns',),
                      OPT+('--validate-wg-inbound-netns',), OPT+('--experimental-wg-inbound-netns',)):
            reject(args.core, flags)
        with core(args.nano, root, original(via, free_port())) as path:
            _, s = closed_status(path); assert not s['capabilities']['spec_v3_hysteria2'] and 'namedHy2UdpConnections' not in s
        with core(args.core, root, doc, extra_env=env) as path, contextlib.ExitStack() as lanes:
            pid, s = closed_status(path); assert 'socksHy2UdpReceiveSlots' not in s and 'namedHy2UdpConnections' not in s
            blocked = lane(lanes, via); quiet(blocked, target)
            direct = lane(lanes, doc['inbounds']['direct']['listen']['port']); exchange([direct], target, pid, a, 4096)
        print('PASS startup: Full default, Nano, NOFILE 223/224, WG/expanded profiles, TLS+UDP and UDP+TLS', flush=True)
        for n in (16, 24, 32): smoke(args.core, root, doc, env, a, target, via, n)
        smoke(args.tls_core, root, doc, env, a, target, via, 16)
        generations(args, root, doc, env, a, b_port, b, target, via, ca, crt, key)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for opt in ('core', 'tls-core', 'hysteria-cli', 'nano', 'native-probe'): parser.add_argument('--'+opt, required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or os.getpid() != 1 or socket.if_nameindex() != [(1, 'lo')]:
        parser.error('run the Make target in its private net/mount/PID namespaces, with assertions enabled')
    with tempfile.TemporaryDirectory(prefix='named-udp24-') as tmp, soft_nofile(224): run(args, Path(tmp))
