#!/usr/bin/env python3
"""Full named HY2: real response-first downloads and controlled QUIC terminal errors."""
import argparse
import concurrent.futures
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

from prototype_hy2_outbound_test import (certificate, cli_peer, control, core, core_pid, free_port,
                                         greeting, original, peer_echo_sockets, proc_stats, request, response)
from socks_loopback_test import exact


def config(port, upstream):
    doc = original(port, free_port())
    doc['secrets'] = {'password': {'source': 'env', 'kind': 'password', 'name': 'STEER_LAB_HY2_TOKEN'},
                      'roots': {'source': 'env', 'kind': 'certificate', 'name': 'STEER_TEST_HY2_CA'}}
    doc['outbounds']['hy'] = {'plugin': 'hysteria2:bundle', 'flow': ['stream'], 'transport': {'type': 'quic'},
                              'security': {'type': 'tls', 'server_name': 'localhost', 'verify': True},
                              'options': {'password': {'secret': 'password'}, 'ca_bundle': {'secret': 'roots'}},
                              'endpoint': {'address': '127.0.0.1', 'port': upstream}}
    doc['routing']['rules'].append({'match': {'inbound': ['via']}, 'name': 'test', 'outbound': 'hy'})
    return doc


def settled(path, pid, idle):
    end = time.monotonic() + 5
    while True:
        code, st = control(path, 'STATUS')
        fd = proc_stats(pid)['fd']
        if code == 200 and st['activeClients'] == 0 and fd == idle:
            return
        assert time.monotonic() < end, (st['activeClients'], fd, idle)
        time.sleep(.02)


def connect(sock, via, target):
    sock.settimeout(8)
    sock.connect(('127.0.0.1', via))
    greeting(sock)
    sock.sendall(request(target))
    assert response(sock) == 0


def http_header(n):
    return f'HTTP/1.1 200 OK\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n'.encode()


def download(via, target, lane, size, slow):
    body = bytearray()
    err = None
    with socket.socket() as sock:
        if slow:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        connect(sock, via, target)
        sock.sendall(f'GET /{lane} HTTP/1.1\r\nHost: local\r\n\r\n'.encode())  # intentionally no SHUT_WR
        if slow:
            time.sleep(.15)
        try:
            while data := sock.recv(8192 if slow else 65536):
                body.extend(data)
                assert len(body) <= size + 1024
                if slow:
                    time.sleep(.001)
        except OSError as e:
            if e.errno is None:  # deadline is never EOF
                raise
            err = e.errno
    header = http_header(size)
    return body.startswith(header), body[len(header):], err


def get_group(via, oracle, pid, size, count, slow):
    payload = [hashlib.shake_256(f'named-{lane}'.encode()).digest(size) for lane in range(count)]
    with socket.socket() as listener, concurrent.futures.ThreadPoolExecutor(count * 2) as pool, \
            contextlib.ExitStack() as peers:
        listener.bind(('127.0.0.1', 0)); listener.listen(count); listener.settimeout(8)
        port = listener.getsockname()[1]
        results = [pool.submit(download, via, port, i, size, slow) for i in range(count)]
        sockets = {}
        for _ in results:
            sock = peers.enter_context(listener.accept()[0]); sock.settimeout(8)
            head = bytearray()
            while not head.endswith(b'\r\n\r\n'):
                part = sock.recv(512)
                assert part and len(head) < 1024
                head.extend(part)
            lane = int(head.split(b' ')[1][1:])
            assert lane not in sockets and 0 <= lane < count
            sock.setblocking(False)
            try:
                raise AssertionError(('expected open, idle upload', sock.recv(1, socket.MSG_PEEK)))
            except BlockingIOError:
                pass
            sock.settimeout(8); sockets[lane] = sock
        # All GETs reached the origin together, none took a direct path.
        assert len(peer_echo_sockets(oracle, port)) == count and not peer_echo_sockets(pid, port)

        def reply(lane, sock):
            sock.sendall(http_header(size)); sock.sendall(payload[lane]); sock.shutdown(socket.SHUT_WR)

        writers = [pool.submit(reply, i, s) for i, s in sockets.items()]
        for w in writers:
            w.result()
        failed = 0
        for i, f in enumerate(results):
            header_ok, got, err = f.result()
            ok = header_ok and err is None and got == payload[i]
            print(json.dumps(dict(size=size, slow=slow, lane=i, count=count, got=len(got), errno=err,
                                  expected_sha256=hashlib.sha256(payload[i]).hexdigest(),
                                  got_sha256=hashlib.sha256(got).hexdigest(), ok=ok)), flush=True)
            failed += not ok
        return failed


def peer_line(peer):
    assert select.select([peer.stdout], [], [], 5)[0], 'terminal peer deadline'
    line = peer.stdout.readline().split()
    assert line, ('terminal peer exited', peer.poll())
    return line


def watched(pid):
    proc = Path(f'/proc/{pid}')
    result = set()
    for path in (proc / 'fdinfo').iterdir():
        try:
            result.update(int(row.split()[1]) for row in path.read_text().splitlines() if row.startswith('tfd:'))
        except FileNotFoundError:
            pass
    return result


def unregistered(pid, udp):
    """Wait for epoll DEL on this still-owned UDP socket, not just receipt of a TCP FIN."""
    end = time.monotonic() + 4
    while udp in watched(pid):
        assert time.monotonic() < end, ('terminal UDP still watched', udp)
        time.sleep(.01)


def controlled(case, args, tmp, crt, key, env):
    # One connection per peer, fixed manual 512-byte stream window (including TCPRequest).
    with subprocess.Popen([args.terminal_peer, crt, key], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as peer:
        try:
            tag, port = peer_line(peer)
            assert tag == b'PORT'
            via = free_port()
            with core(args.core, tmp, config(via, int(port)), extra_env=env,
                      extra_args=('--hy2-outbound-tcp-flows', str(args.capacity))) as path:
                pid = core_pid(path); idle = proc_stats(pid)['fd']
                with socket.socket() as sock:
                    connect(sock, via, 1234)
                    rx, head, fin = peer_line(peer)
                    assert rx == b'RX' and fin == b'0' and 0 < int(head) < 512
                    remote = f'0100007F:{int(port):04X}'
                    inodes = {r.split()[9] for r in Path(f'/proc/{pid}/net/udp').read_text().splitlines()[1:]
                              if r.split()[2] == remote}
                    fds = []
                    for f in Path(f'/proc/{pid}/fd').iterdir():
                        try:
                            if os.readlink(f) in {f'socket:[{i}]' for i in inodes}:
                                fds.append(f)
                        except FileNotFoundError:
                            pass
                    udp, = fds
                    udp_identity = os.readlink(udp)
                    assert int(udp.name) in watched(pid)
                    cmd = peer.stdin.write
                    if case == 'rx-reset0':
                        sock.shutdown(socket.SHUT_WR)
                        assert peer_line(peer) == [b'RX', head, b'1']
                        cmd(b'R')  # genuine RESET_STREAM(0) of the receive direction
                    elif case == 'no-fin':
                        cmd(b'S')
                        assert not select.select([sock], [], [], .12)[0], 'STOP alone became EOF'
                        cmd(b'R')
                    elif case == 'unacked':
                        sock.sendall(b'U' * 8192)
                        assert peer_line(peer) == [b'RX', b'512', b'0']
                        cmd(b'F')
                        assert exact(sock, 32768) == b'T' * 32768
                        assert not select.select([sock], [], [], .12)[0], 'EOF with unacked upload'
                        cmd(b'S')
                    elif case == 'stop7':
                        cmd(b'X'); time.sleep(.12); cmd(b'F')
                    elif case == 'stop-before-write':
                        cmd(b'S')
                        assert not select.select([sock], [], [], .12)[0]
                        sock.sendall(b'new payload')
                    elif case == 'stop-before-finish':
                        cmd(b'S')
                        assert not select.select([sock], [], [], .12)[0]
                        sock.shutdown(socket.SHUT_WR)
                        assert not select.select([sock], [], [], .12)[0], 'empty FIN after STOP aborted RX'
                        cmd(b'F')
                        assert exact(sock, 32768) == b'T' * 32768 and sock.recv(1) == b''
                    else:
                        if case != 'half-open':
                            cmd(b'S')
                        cmd(b'F')
                        assert exact(sock, 32768) == b'T' * 32768 and sock.recv(1) == b''
                        if case == 'half-open':  # FIN without STOP must leave TX usable
                            sock.sendall(b'OK')
                            assert peer_line(peer) == [b'RX', str(int(head) + 2).encode(), b'0']
                        else:
                            unregistered(pid, int(udp.name))
                            assert os.readlink(udp) == udp_identity and control(path, 'STATUS')[1]['activeClients'] == 1
                            if case == 'late-write':
                                sock.sendall(b'late')
                                poll = select.poll(); poll.register(sock, select.POLLERR)
                                assert poll.poll(3000), 'late payload parked after UDP unwatch'
                                error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                                assert error in (errno.ECONNRESET, errno.EPIPE), ('late payload silently lost', error)
                                print(f'{case}: previous RX EOF, subsequent SO_ERROR={error}')
                        if case != 'late-write':
                            sock.shutdown(socket.SHUT_WR)
                            settled(path, pid, idle)
                            assert not sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if case in ('no-fin', 'rx-reset0', 'unacked', 'stop7', 'stop-before-write'):
                        try:
                            while sock.recv(8192):
                                pass
                        except ConnectionResetError as e:
                            assert e.errno == errno.ECONNRESET
                            print(f'{case}: recv errno={e.errno}')
                        else:
                            raise AssertionError(f'{case}: got clean EOF, expected reset')
                settled(path, pid, idle)
                print(f'{case}: PASS, idle FD={idle}', flush=True)
        finally:
            peer.stdin.close()
            try:
                assert peer.wait(timeout=3) == 0
            finally:
                if peer.poll() is None:
                    peer.kill()


def main(args, directory):
    ca, _, crt, key = certificate(directory)
    env = {'STEER_LAB_HY2_TOKEN': 'named-test', 'STEER_TEST_HY2_CA': str(ca)}
    via = free_port()
    failed = 0
    with cli_peer(args.hysteria_cli, crt, key, env) as (up, oracle), \
            core(args.core, directory, config(via, up), extra_env=env,
                 extra_args=('--hy2-outbound-tcp-flows', str(args.capacity))) as path:
        pid = core_pid(path); idle = proc_stats(pid)['fd']
        status = control(path, 'STATUS')[1]
        assert status['hy2TcpFlowsPerOutbound'] == args.capacity
        assert status['capabilities']['spec_v3_hysteria2_tcp_outbound']
        for size, count, slow in ((1024, 1, False), (16384, 4, True), (1 << 20, 1, False),
                                  (8 << 20, 1, True), (8 << 20, 4, True)):
            failed += get_group(via, oracle, pid, size, count, slow)
            settled(path, pid, idle)
        print(f'GET: {failed}/11 failed; idle FD={idle}', flush=True)
    for case in ('rx-reset0', 'unacked', 'no-fin', 'stop7', 'half-open', 'idle-finish', 'late-write',
                 'stop-before-finish', 'stop-before-write'):
        controlled(case, args, directory, crt, key, env)
    return failed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', required=True)
    parser.add_argument('--hysteria-cli', required=True)
    parser.add_argument('--terminal-peer', required=True)
    parser.add_argument('--capacity', type=int, choices=(16, 24, 32), default=16)
    args = parser.parse_args()
    if not __debug__ or socket.if_nameindex() != [(1, 'lo')]:
        parser.error('run with assertions in a loopback-only netns')
    with tempfile.TemporaryDirectory(prefix='named-terminal-') as tmp:
        raise SystemExit(bool(main(args, Path(tmp))))
