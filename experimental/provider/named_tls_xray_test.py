#!/usr/bin/env python3
"""Strict prepared TLS lower binding; two real Xray processes, no WAN or TLS interception."""
import argparse
import contextlib
import errno
import hashlib
import json
from pathlib import Path
import select
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from prototype_hy2_outbound_test import peer_echo_sockets
from prototype_test import free_port
from socks_loopback_test import exact


def data(n, salt):
    return bytes((i*13 + (i >> 7) + (i >> 15)*31 + salt) & 255 for i in range(n))


UP, DOWN = data(65539, 19), data(98317, 137)


def certs(d, name="origin.test"):
    def ssl(*args):
        subprocess.run(['openssl', *args], cwd=d, capture_output=True, check=True, timeout=15)
    for ca in ('good', 'wrong'):
        ssl('req', '-new', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=Lab Root', '-addext', 'basicConstraints=critical,CA:TRUE',
            '-keyout', ca+'.key', '-out', ca+'.pem')
    ssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=unused.invalid',
        '-keyout', 'leaf.key', '-out', 'leaf.csr')
    (d/'ext').write_text(f'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:{name}\n'
                         'extendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n')
    ssl('x509', '-req', '-days', '1', '-in', 'leaf.csr', '-CA', 'good.pem', '-CAkey', 'good.key',
        '-set_serial', '17', '-extfile', 'ext', '-out', 'leaf.pem')


@contextlib.contextmanager
def xray(binary, d, target, tls):
    port = free_port()
    stream = {'network': 'tcp', 'security': 'tls' if tls else 'none'}
    if tls:
        stream['tlsSettings'] = {'minVersion': '1.3', 'maxVersion': '1.3', 'certificates': [
            {'certificateFile': str(d/'leaf.pem'), 'keyFile': str(d/'leaf.key')}]}
    cfg = {'log': {'loglevel': 'warning'}, 'inbounds': [{'listen': '127.0.0.1', 'port': port,
           'protocol': 'vless', 'settings': {'decryption': 'none', 'clients': [
               {'id': '00000000-0000-0000-0000-000000000001'}]}, 'streamSettings': stream}],
           'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow',
                         'network': 'tcp', 'ip': ['127.0.0.1/32'], 'port': str(target)}]}}]}
    config = d/f'xray-{port}.json'
    config.write_text(json.dumps(cfg))
    with (d/f'xray-{port}.log').open('wb') as log:
        p = subprocess.Popen([binary, 'run', '-c', str(config)], stdout=log, stderr=log)
        try:
            end = time.monotonic() + 5
            while True:
                assert p.poll() is None and time.monotonic() < end, 'Xray failed startup'
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1):
                        break
                except OSError:
                    time.sleep(.02)
            yield port, p.pid
        finally:
            p.terminate()
            try:
                p.wait(timeout=4)
            except subprocess.TimeoutExpired:
                p.kill(); p.wait(timeout=4); raise


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        self.server.accepted += 1
        self.request.settimeout(8)
        body = exact(self.request, len(UP))
        assert body == UP
        assert len(peer_echo_sockets(self.server.pid, self.server.server_address[1])) == 1
        self.server.hashes.append(hashlib.sha256(body).hexdigest())
        release = self.server.release
        self.request.sendall(DOWN)
        assert release.wait(15)


class Tap(socketserver.BaseRequestHandler):
    """Forward unchanged wire bytes; retain bounded client-side records on EVERY dial."""
    def handle(self):
        wire = bytearray()
        self.server.flights.append(wire)
        with socket.create_connection(('127.0.0.1', self.server.port), timeout=5) as upstream:
            self.request.settimeout(8)
            streams = [self.request, upstream]
            while streams:
                ready = select.select(streams, [], [], 10)[0]
                if not ready:
                    return
                for src in ready:
                    dst = upstream if src is self.request else self.request
                    try:
                        part = src.recv(65536)
                        if not part:
                            streams.remove(src)
                            try:
                                dst.shutdown(socket.SHUT_WR)
                            except OSError as e:
                                if e.errno != errno.ENOTCONN:
                                    raise
                            continue
                        if src is self.request:
                            assert len(wire) + len(part) <= 256 * 1024
                            wire.extend(part)
                        dst.sendall(part)
                    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                        return


class CheckedServer(socketserver.ThreadingTCPServer):
    def handle_error(self, request, address):
        self.errors.append(sys.exc_info()[1])


@contextlib.contextmanager
def server(handler):
    with CheckedServer(('127.0.0.1', 0), handler) as srv:
        srv.errors = []
        thread = threading.Thread(target=srv.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        try:
            yield srv
        finally:
            srv.shutdown(); thread.join()
    assert not srv.errors, srv.errors


def run(probe, peer, target, ca, name, mode):
    target.pid = peer[1]
    target.release = threading.Event()
    accepted = target.accepted
    with server(Tap) as tap:
        tap.port, tap.flights = peer[0], []
        try:
            r = subprocess.run([probe, str(ca), name, str(tap.server_address[1]),
                                str(target.server_address[1]), mode], capture_output=True, timeout=15)
        finally:
            target.release.set()
    assert r.returncode == 0 and not r.stderr, (mode, r.returncode, r.stdout, r.stderr)
    fields = dict(kv.split('=') for kv in r.stdout.decode().split())
    assert fields['drained'] == '1'
    numbers = tuple(int(fields[k]) for k in ('open_code', 'tx', 'rx'))
    if mode in ('ok', 'pool'):
        assert numbers == (0, len(UP), len(DOWN))
        assert target.hashes[-1] == hashlib.sha256(UP).hexdigest()
    else:
        assert numbers[0] != 0 and numbers[1:] == (0, 0)
    assert (int(fields['second_code']) == 5) == (mode == 'pool')
    assert target.accepted-accepted == int(mode in ('ok', 'pool'))
    assert len(tap.flights) == 1, 'unexpected extra dial or missing first flight'
    wire, = tap.flights
    assert len(wire) >= 6 and wire[0] == 22 and wire[5] == 1, 'not ClientHello'
    at, records = 0, []
    while at < len(wire):
        head = wire[at:at+5]
        assert len(head) == 5 and head[0] in (20, 21, 22, 23) and head[1:3] in (b'\x03\x01', b'\x03\x03')
        size = int.from_bytes(head[3:], 'big'); assert 0 < size <= 16640
        records.append(head[0]); at += 5 + size
    assert at == len(wire), 'truncated record or non-TLS suffix'
    if mode in ('plain', 'auth'):
        assert 23 not in records, 'application records on a rejected handshake'
    print(json.dumps(dict(mode=mode, ca=ca.stem, name=name, xray_pid=peer[1],
          target_accepts=target.accepted-accepted, client_records=records, **fields)), flush=True)


def plain_peer_control(peer, target):
    # Prove this exact negative peer is a working *plain* VLESS endpoint.
    # This independent oracle connection is never made by the TLS probe.
    target.pid = peer[1]; target.release = threading.Event()
    try:
        with socket.create_connection(('127.0.0.1', peer[0]), timeout=8) as s:
            port = target.server_address[1].to_bytes(2, 'big')
            header = bytes(16) + b'\x01\x00\x01' + port + b'\x01\x7f\0\0\x01'
            s.sendall(header + UP)
            assert exact(s, 2) == bytes(2) and exact(s, len(DOWN)) == DOWN
        print(json.dumps(dict(plain_positive_control=True, xray_pid=peer[1])), flush=True)
    finally:
        target.release.set()



def main():
    p = argparse.ArgumentParser()
    p.add_argument('--probe', required=True); p.add_argument('--xray', required=True)
    args = p.parse_args()
    assert socket.if_nameindex() == [(1, 'lo')]
    with tempfile.TemporaryDirectory() as tmp, server(Target) as target:
        d = Path(tmp); certs(d); port = target.server_address[1]
        target.accepted, target.hashes = 0, []
        with xray(args.xray, d, port, True) as secure, xray(args.xray, d, port, False) as plain:
            plain_peer_control(plain, target)
            for peer, ca, name, mode in [(secure, 'good', 'origin.test', 'ok'),
                    (secure, 'wrong', 'origin.test', 'auth'), (secure, 'good', 'wrong.test', 'auth'),
                    (plain, 'good', 'origin.test', 'plain'), (secure, 'good', 'origin.test', 'pool'),
                    (secure, 'good', 'origin.test', 'ok')]:
                run(args.probe, peer, target, d/(ca+'.pem'), name, mode)
        assert target.accepted == len(target.hashes) == 4
        print('sha256 up='+hashlib.sha256(UP).hexdigest()+' down='+hashlib.sha256(DOWN).hexdigest())


if __name__ == '__main__':
    main()
