#!/usr/bin/env python3
"""One read of trust per named TCP+UDP outbound, including a real worker handoff."""
import argparse
import contextlib
import os
from pathlib import Path
import select
import socket
import subprocess
import time
import tempfile

from hy2_adapter_test import Echo
from hy2_udp_client_test import owned_udp
from named_hy2_terminal_test import config, settled
from prototype_hy2_outbound_test import (ca_gate, certificate, cli_peer, closed_status, control,
                                         flow, free_port, peer_echo_sockets, proc_stats,
                                         receive, roundtrip, start_request)


def udp_port():
    with socket.socket(type=socket.SOCK_DGRAM) as reserved:
        reserved.bind(('127.0.0.1', 0))
        return reserved.getsockname()[1]


def udp_roundtrip(root, oracle, ingress, ca, token, peer, pid):
    # An independent HY2 client drives the Full HY2 listener. The default SOCKS
    # ingress deliberately does not support routing UDP into this backend.
    with socket.socket(type=socket.SOCK_DGRAM) as target, socket.socket(type=socket.SOCK_DGRAM) as sender:
        target.bind(('127.0.0.1', 0)); target.settimeout(4); sender.settimeout(4)
        forward = ('127.0.0.1', udp_port())
        cfg = root/'forward.yaml'
        cfg.write_text(f'server: 127.0.0.1:{ingress}\nauth: {token}\ntls:\n  ca: {ca}\n  sni: localhost\n'
                       f'udpForwarding:\n  - listen: 127.0.0.1:{forward[1]}\n    remote: 127.0.0.1:{target.getsockname()[1]}\n')
        with subprocess.Popen([oracle, '--disable-update-check', '-c', cfg, 'client'], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as client:
            try:
                end = time.monotonic() + 5
                while not owned_udp(client.pid, forward[1]):
                    assert client.poll() is None and time.monotonic() < end, 'UDP forward not ready'
                    time.sleep(.02)
                data = os.urandom(997)
                sender.sendto(data, forward)
                got, addr = target.recvfrom(1024)
                assert got == data and owned_udp(peer, addr[1]) and not owned_udp(pid, addr[1])
                target.sendto(data[::-1], addr)
                assert sender.recvfrom(1024) == (data[::-1], forward)
            finally:
                client.terminate()
                try: client.wait(timeout=5)
                except subprocess.TimeoutExpired: client.kill()


def run(root, binary, oracle):
    ca, _, crt, key = certificate(root)
    env = {'STEER_LAB_HY2_TOKEN': 'local-pair-fixture', 'STEER_TEST_HY2_CA': str(ca)}
    with cli_peer(oracle, crt, key, env, udp=True) as (upstream, peer), contextlib.closing(Echo()) as echo:
        via = free_port()
        doc = config(via, upstream)
        ingress = udp_port()
        for name, kind, file in [('cert', 'certificate', crt), ('key', 'private_key', key)]:
            env_name = 'STEER_TEST_' + name.upper()
            env[env_name] = str(file)
            doc['secrets'][name] = {'source': 'env', 'kind': kind, 'name': env_name}
        doc['inbounds']['hyin'] = {
            'plugin': 'hysteria2:bundle', 'flow': ['stream', 'datagram'],
            'listen': {'address': '127.0.0.1', 'port': ingress},
            'options': {'principal_id': 'test', 'password': {'secret': 'password'}},
            'transport': {'type': 'quic'},
            'security': {'type': 'tls', 'certificate': {'secret': 'cert'}, 'private_key': {'secret': 'key'}}}
        for key in ('direct', 'deny'):
            doc['outbounds'][key]['flow'] = ['stream', 'datagram']
        doc['routing']['rules'].append({'name': 'inbound-udp', 'match': {'inbound': ['hyin']}, 'outbound': 'hy'})
        doc['outbounds']['hy'].update(flow=['stream', 'datagram'], variant='numeric-udp-1000')
        tcp_port = echo.listener.getsockname()[1]
        with ca_gate(binary, root, doc, env) as (ctl, arm, notify, release, pid):
            idle = proc_stats(pid)['fd']
            with flow(via, tcp_port) as old:
                roundtrip(old, b'before-apply')
                arm.write_bytes(b'1')
                with start_request(ctl, 'APPLY', doc, 1) as pending:
                    assert select.select([notify], [], [], 5)[0] and os.read(notify, 1) == b'1'
                    # First fd is open; withdrawing the name cannot invalidate its contents.
                    ca.rename(root/'previous.pem')
                    roundtrip(old, b'owner-continues-during-prepare')
                    os.write(release, b'g')
                    code, response = receive(pending)
                    assert code == 200 and response['revision'] == 2, (code, response)
                assert control(ctl, 'VALIDATE', doc)[0] == 422  # the NEXT snapshot has no file
                assert control(ctl, 'APPLY', doc, 2)[0] == 422
                assert control(ctl, 'GET')[1]['revision'] == 2
                with flow(via, tcp_port) as fresh:
                    roundtrip(old, b'old-generation'); roundtrip(fresh, b'published-generation')
                    assert len(peer_echo_sockets(peer, tcp_port)) == 2 and not peer_echo_sockets(pid, tcp_port)
                    udp_roundtrip(root, oracle, ingress, root/'previous.pem', env['STEER_LAB_HY2_TOKEN'], peer, pid)
            settled(ctl, pid, idle)
            assert closed_status(ctl)[1]['retainedGenerations'] == 1
            print(f'PASS: one CA snapshot, old and new TCP plus tagged UDP via peer; revision 2; FD {idle} restored')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True, help='Full test build with read barrier')
    parser.add_argument('--hysteria-cli', type=Path, required=True)
    args = parser.parse_args()
    if not __debug__ or socket.if_nameindex() != [(1, 'lo')]:
        parser.error('requires assertions and a loopback-only network namespace')
    with tempfile.TemporaryDirectory(prefix='steer-hy2-prepare-') as tmp:
        run(Path(tmp), args.core.resolve(strict=True), args.hysteria_cli.resolve(strict=True))
