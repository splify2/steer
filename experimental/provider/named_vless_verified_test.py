#!/usr/bin/env python3
"""Volatile Full opt-in only. Run in an isolated loopback namespace."""
import argparse
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

from named_tls_xray_test import Tap, certs, server, xray
from named_vless_capacity_test import document, finish, metrics, no_slot, soft_nofile
from prototype_hy2_outbound_test import closed_status, peer_echo_sockets
from prototype_test import control, core
from prototype_vless_outbound_test import connect_via
from socks_loopback_test import exact

FLAG = '--named-vless-verified-tls'
UUID = '00000000-0000-0000-0000-000000000001'  # independent Xray fixture identity


def bodies(seq):
    return tuple(hashlib.shake_256(f'{seq}:{n}'.encode()).digest(n) for n in (32771, 49157))


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        with self.server.lock:
            self.server.accepted += 1
        while seq := int.from_bytes(exact(self.request, 2), 'big'):
            up, down = bodies(seq)
            received = exact(self.request, len(up))
            assert received == up, 'incorrect upload at target'
            with self.server.lock:
                self.server.proofs.append((seq, hashlib.sha256(received).hexdigest()))
            self.request.sendall(down)


def transfer(sock, target, seq):
    up, down = bodies(seq)
    sock.sendall(seq.to_bytes(2, 'big') + up)
    received = exact(sock, len(down))
    assert received == down, 'incorrect download at client'
    with target.lock:
        assert target.proofs.count((seq, hashlib.sha256(up).hexdigest())) == 1
    return hashlib.sha256(received).hexdigest()


def config(port):
    d, via, _ = document(port)
    del d['inbounds']['direct'], d['outbounds']['direct'], d['outbounds']['deny']
    d['secrets']['ca'] = {'kind': 'certificate', 'source': 'env', 'name': 'LAB_CA_A'}
    proxy = d['outbounds']['proxy']
    proxy.update(transport={'type': 'tcp'}, security={'type': 'tls', 'server_name': 'a.test', 'verify': True})
    proxy['options']['ca_bundle'] = {'secret': 'ca'}
    return d, via


def cli(args, d, cfg, env):
    seed = d/'seed'
    seed.write_text(json.dumps(cfg))
    def refused(binary, flags, code, environment=env):
        ctl = d/'absent.sock'
        r = subprocess.run([binary, '--config', seed, '--control', ctl, *flags], env=dict(os.environ, **environment),
                           capture_output=True, timeout=5)
        assert r.returncode == code and not r.stdout and not ctl.exists(), (flags, code, r.returncode)
        assert UUID.encode() not in r.stderr and str(d).encode() not in r.stderr
    for binary in (args.base, args.nano):
        refused(binary, [FLAG], 2)
    for binary in (args.base, args.core, args.nano):
        refused(binary, [], 1)
    for flags in ([FLAG, FLAG], [FLAG, '--state-dir', str(d), '--experimental-durable-split'], ['--vless-outbound-tcp-flows', '96', FLAG],
                  [FLAG, '--hy2-outbound-tcp-flows', '32'], ['--direct-tcp-clients', '100', FLAG]):
        refused(args.core, flags, 2)
    with soft_nofile(127):
        refused(args.core, [FLAG], 2)
    # Same binary and flag, but bad CA at bootstrap after the worker exists.
    refused(args.core, [FLAG], 1, dict(env, LAB_CA_A=env['LAB_CA_BAD']))


def exercise(args, d, target, a, b, plain):
    target_port = target.server_address[1]
    a_doc, via = config(a[0])
    b_doc = copy.deepcopy(a_doc)
    proxy = b_doc['outbounds']['proxy']
    proxy['endpoint']['port'] = b[0]
    proxy['security']['server_name'] = 'b.test'
    b_doc['secrets']['ca']['name'] = 'LAB_CA_B'
    env = dict(STEER_TEST_UUID=UUID, LAB_CA_A=str(d/'a/good.pem'), LAB_CA_B=str(d/'b/good.pem'),
               LAB_LEAF=str(d/'a/leaf.pem'), LAB_NO_SIGN=str(d/'no-sign.pem'),
               LAB_CA_BAD=str(d/'bad'), LAB_FIFO=str(d/'fifo'), LAB_LARGE=str(d/'large'), LAB_RELATIVE='relative.pem')
    # A CA bit alone is insufficient if KeyUsage forbids signing certificates.
    subprocess.run(['openssl', 'req', '-new', '-x509', '-key', str(d/'a/good.key'), '-days', '1',
                    '-subj', '/CN=Lab Root', '-addext', 'basicConstraints=critical,CA:TRUE',
                    '-addext', 'keyUsage=critical,digitalSignature', '-out', env['LAB_NO_SIGN']], check=True)
    (d/'bad').write_bytes(b'not a trust anchor')
    (d/'large').write_bytes(b'x'*65537)
    os.mkfifo(d/'fifo')
    cli(args, d, a_doc, env)
    # Known-live plaintext Xray, same UUID and target before the downgrade test.
    raw, raw_via, _ = document(plain[0])
    with core(args.core, d, raw, extra_env=env):
        s, _ = connect_via(raw_via, target_port)
        with s:
            transfer(s, target, 1); finish(s)
    with soft_nofile(128), core(args.core, d, a_doc, extra_env=env, extra_args=[FLAG]) as ctl, contextlib.ExitStack() as stack:
        pid, initial = closed_status(ctl)
        assert initial['capabilities'] == {'spec_v3_profile': 'named-vless-verified-tls-v1',
            'spec_v3_vless_tcp_verified_tls_outbound': True, 'providers': ['socks', 'vless']}
        assert initial['tcpClientLimit'] == 4 and 'vlessTcpStreamsPerOutbound' not in initial
        def state(clients, rev, retained, fd=None):
            end = time.monotonic() + 5
            while True:
                same, st = closed_status(ctl)
                snap = metrics(pid)
                assert same == pid and st['revision'] == st['generation'] == rev and st['runtimeReady']
                assert not peer_echo_sockets(pid, target_port), 'direct bypass'
                if (st['activeClients'], st['retainedGenerations']) == (clients, retained) and (fd is None or snap['fd'] == fd):
                    return snap
                assert time.monotonic() < end, (clients, retained, fd, snap, st['retainedGenerations'])
                time.sleep(.015)
        def admit(seq):
            s, bound = connect_via(via, target_port)
            stack.enter_context(s)
            assert bound == bytes(6)
            transfer(s, target, seq)
            return s
        def unchanged(doc, rev):
            code, got = control(ctl, 'GET')
            assert code == 200 and got['revision'] == rev and got['document'] == doc
            for secret in (UUID, str(d), 'BEGIN CERTIFICATE'):
                assert secret not in json.dumps(got) and secret not in json.dumps(closed_status(ctl)[1])
        idle = state(0, 1, 1)
        # Removing the CA file affects future prepares, not NEW dials of the published snapshot.
        ca = Path(env['LAB_CA_A']); ca.rename(d/'saved')
        assert control(ctl, 'VALIDATE', a_doc)[0] == 422
        old = admit(2); (d/'saved').rename(ca)
        a_fds = peer_echo_sockets(pid, a[0]); assert len(a_fds) == len(peer_echo_sockets(a[1], target_port)) == 1
        steady = state(1, 1, 1, idle['fd'] + 2)
        variants = [lambda d, p: p.pop('security'), lambda d, p: p['security'].update(verify=False),
            lambda d, p: p['security'].update(type='reality'), lambda d, p: p['security'].update(server_name='bad,name'),
            lambda d, p: p['security'].update(alpn=['h2']), lambda d, p: p.update(variant='vision'),
            lambda d, p: p['options'].pop('ca_bundle'), lambda d, p: p['options'].update(ca_bundle=ca.read_text()),
            lambda d, p: p['options'].update(uuid=UUID), lambda d, p: d['secrets']['ca'].update(kind='password'),
            lambda d, p: d['secrets']['ca'].update(source='inline'), lambda d, p: d['outbounds'].update(direct={'type':'direct'}),
            lambda d, p: d['outbounds'].update(other=p), lambda d, p: d['inbounds']['via']['options'].update(udp_associate=True),
            lambda d, p: d['inbounds']['via']['listen'].update(address='0.0.0.0'),
            lambda d, p: d['secrets']['id'].update(name='LAB_MISSING_UUID')]
        for name in ('LAB_MISSING_CA', 'LAB_CA_BAD', 'LAB_LARGE', 'LAB_FIFO', 'LAB_RELATIVE'):
            variants.append(lambda d, p, name=name: d['secrets']['ca'].update(name=name))
        for i, edit in enumerate(variants):
            invalid = copy.deepcopy(a_doc); edit(invalid, invalid['outbounds']['proxy'])
            assert control(ctl, 'VALIDATE', invalid)[0] == control(ctl, 'APPLY', invalid, 1)[0] == 422, i
        ca_roles = {}
        for name in ('LAB_LEAF', 'LAB_NO_SIGN'):
            invalid = copy.deepcopy(a_doc); invalid['secrets']['ca']['name'] = name
            codes = [control(ctl, 'VALIDATE', invalid)[0], control(ctl, 'APPLY', invalid, 1)[0]]
            assert codes == [422, 422], (name, codes)
            ca_roles[name] = codes
        unchanged(a_doc, 1); state(1, 1, 1, steady['fd'])
        # Fail AFTER constructing the candidate VLESS/TLS/native stack, not a syntax failure.
        busy = copy.deepcopy(b_doc); busy['inbounds']['via']['listen']['port'] = target_port
        assert control(ctl, 'VALIDATE', busy)[0] == 200 and control(ctl, 'APPLY', busy, 1)[0] == 422
        unchanged(a_doc, 1); state(1, 1, 1, steady['fd']); transfer(old, target, 3)
        assert control(ctl, 'APPLY', b_doc, 1)[0] == 200
        mixed = [admit(n) for n in range(4, 7)]
        at_limit = state(4, 2, 2)
        assert len(peer_echo_sockets(pid, b[0])) == len(peer_echo_sockets(b[1], target_port)) == 3
        assert peer_echo_sockets(pid, a[0]) == a_fds
        no_slot(via); assert control(ctl, 'APPLY', a_doc, 2)[0] == 503
        unchanged(b_doc, 2); transfer(old, target, 7)
        for seq, s in enumerate(mixed, 8): transfer(s, target, seq)
        finish(old); state(3, 2, 1)
        fourth = admit(11); no_slot(via)
        assert len(peer_echo_sockets(pid, b[0])) == len(peer_echo_sockets(b[1], target_port)) == 4
        finish(fourth, *mixed); state(0, 2, 1, idle['fd'])
        accepted = target.accepted; rev = 2
        for label, peer, name, trust in [('wrong-ca', b, 'b.test', 'LAB_CA_A'), ('wrong-host', b, 'a.test', 'LAB_CA_B'),
                                          ('plaintext', plain, 'a.test', 'LAB_CA_A')]:
            with server(Tap) as tap:
                tap.flights, tap.port = [], peer[0]
                wrong = copy.deepcopy(b_doc); p = wrong['outbounds']['proxy']; p['endpoint']['port'] = tap.server_address[1]
                p['security']['server_name'] = name; wrong['secrets']['ca']['name'] = trust
                assert control(ctl, 'VALIDATE', wrong)[0] == control(ctl, 'APPLY', wrong, rev)[0] == 200
                rev += 1
                denied, _ = connect_via(via, target_port, expected=1); denied.close()
                state(0, rev, 1, idle['fd'])
            wire, = tap.flights
            assert wire[:1] == b'\x16' and wire[5:6] == b'\x01'
            pos = 0
            while pos < len(wire):
                assert wire[pos] in (20, 21, 22) and wire[pos+1:pos+3] in (b'\x03\x01', b'\x03\x03')
                size = int.from_bytes(wire[pos+3:pos+5], 'big'); assert 0 < size <= 16640
                pos += 5 + size
            assert pos == len(wire) and target.accepted == accepted
            print(json.dumps(dict(negative=label, revision=rev, dials=1, application_records=0, new_target_accepts=0)))
        # Reapply A after all rejections; should need neither a process restart nor retry loops.
        assert control(ctl, 'APPLY', a_doc, rev)[0] == 200
        last = admit(12); digest = transfer(last, target, 13); finish(last)
        final = state(0, rev+1, 1, idle['fd']); unchanged(a_doc, rev+1)
        assert len(target.proofs) == 13
        print(json.dumps(dict(round_trips=len(target.proofs), bytes_per_round=[32771,49157], last_tx_sha256=target.proofs[-1][1],
                last_rx_sha256=digest, model_rejections=len(variants), ca_role_rejections=ca_roles, late_rollback=422, third_generation=503,
                idle=idle, two_generations=at_limit, final=final)))


def main():
    p = argparse.ArgumentParser()
    for arg in ('core','base','nano','xray'): p.add_argument('--'+arg, required=True)
    args = p.parse_args()
    assert socket.if_nameindex() == [(1,'lo')]
    with tempfile.TemporaryDirectory() as tmp, server(Target) as target, contextlib.ExitStack() as stack:
        d = Path(tmp); target.proofs, target.accepted, target.lock = [], 0, threading.Lock()
        for side in ('a', 'b'):
            (d/side).mkdir(); certs(d/side, side+'.test')
        a, b, plain = [stack.enter_context(xray(args.xray, d/s, target.server_address[1], tls))
                       for s, tls in [('a',True), ('b',True), ('a',False)]]
        assert len({a[1],b[1],plain[1]}) == 3
        exercise(args, d, target, a, b, plain)


if __name__ == '__main__':
    main()
