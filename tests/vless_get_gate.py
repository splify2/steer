#!/usr/bin/env python3
"""GET checks for vless-bulk-bench-netns.py; only its private topology is supported."""
import concurrent.futures as cf
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess as sp
import sys
import time

N = 24
PORT = 18022
IP = '203.0.113.7'
PEER = ['ip', 'netns', 'exec', 'bulk-peer']
D = Path('/run/get-gate')


def wait(f, label, timeout=12):
    until = time.monotonic() + timeout
    while not f():
        if time.monotonic() > until:
            raise RuntimeError(label)
        time.sleep(0.015)


def nbody(i):
    return 16 << 20 if i == 0 else 150013 if i == 1 else (1 << 20) + 791 * i


def head(i):
    return f'HTTP/1.1 200 OK\r\nContent-Length: {nbody(i)}\r\nConnection: close\r\n\r\n'.encode()


def req(i):
    return f'GET /{i} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n'.encode()


def emit(**k):
    print(json.dumps(k, sort_keys=True), flush=True)


def server():

    class Handler(socketserver.StreamRequestHandler):

        def handle(self):
            c = self.request
            c.settimeout(20)
            first = self.rfile.readline(128)
            i = int(first.split()[1][1:])
            assert 0 <= i < N
            assert first + b''.join(self.rfile.readline(128) for _ in range(3)) == req(i)
            if i < 2:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
            (D / f'open-{i}').touch(exist_ok=False)
            wait(lambda: (D / 'go').exists(), 'go')
            c.sendall(head(i))
            off = 0
            with open('/run/origin/big.bin', 'rb') as src:
                src.seek(i * 7919)
                while off < nbody(i):
                    if i == N - 1 and off >= 32768:
                        wait(lambda: (D / 'last').exists(), 'last', 25)
                    b = src.read(min(32768, nbody(i) - off))
                    assert b
                    c.sendall(b)
                    off += len(b)
                    if i == 0:
                        tmp = D / 'w.tmp'
                        tmp.write_text(str(off))
                        tmp.replace(D / 'slow')
            c.shutdown(socket.SHUT_WR)
            (D / f'fin-{i}').touch(exist_ok=False)

    class S(socketserver.ThreadingTCPServer):
        request_queue_size = 64
        daemon_threads = True
    with S((IP, PORT), Handler) as s:
        (D / 'ready').touch()
        s.serve_forever()


def snap(pid, phase):
    p = Path('/proc') / str(pid)
    fd = len(list((p / 'fd').iterdir()))
    roll = {}
    for row in (p / 'smaps_rollup').read_text().splitlines():
        if row.split()[0] in ('Rss:', 'Anonymous:', 'Private_Dirty:'):
            roll[row.split()[0][:-1]] = int(row.split()[1])
    emit(phase=phase, fd=fd, KiB=roll)
    return fd


def owned(pid, port):
    root = Path('/proc') / str(pid)
    fds = set()
    for f in (root / 'fd').iterdir():
        try:
            fds.add(os.readlink(f))
        except FileNotFoundError:
            pass
    return sum(1 for tab in ('tcp', 'tcp6') for row in (root / 'net' / tab).read_text().splitlines()[1:]
               if (bits := row.split())[3] == '01' and int(bits[2].split(':')[1], 16) == port
               and f'socket:[{bits[9]}]' in fds)


def mixed(log, client, peer, payload, long_halfclose):
    assert payload.stat().st_size >= (16 << 20) and __debug__
    D.mkdir()
    # Bound OS queues only inside both fresh namespaces; the timed mode uses defaults.
    for ns in ([], PEER):
        sp.run([*ns, 'sysctl', '-qw', 'net.ipv4.tcp_rmem=4096 32768 65536', 'net.ipv4.tcp_wmem=4096 32768 65536'], check=True)
    with (log / 'stress-origin.log').open('wb') as out, contextlib.ExitStack() as stack:
        origin = sp.Popen([*PEER, sys.executable, '-B', __file__, 'serve'], stdout=out, stderr=out)

        def stop():
            origin.terminate()
            origin.wait(3)
        stack.callback(stop)
        wait(lambda: (D / 'ready').exists(), 'origin')
        pid = client.pid
        idle = snap(pid, 'boot')
        socks = []
        readers = []
        ports = []
        for i in range(N):
            c = stack.enter_context(socket.socket())
            c.settimeout(20)
            if i < 2:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            c.connect((IP, PORT))
            ports.append(c.getsockname()[1])
            c.sendall(req(i))
            socks.append(c)
            readers.append(stack.enter_context(c.makefile('rb')))
        wait(lambda: len(list(D.glob('open-*'))) == N, 'all origin accepts')
        assert owned(peer.pid, PORT) == N and (not owned(pid, PORT))
        snap(pid, 'open24')
        (D / 'go').touch()
        for i, r in enumerate(readers):
            assert r.read(len(head(i))) == head(i)
        # One residual-FIN lane and one fast neighbor also close their upload.
        # For the 16 MiB paused upload-half-closed GET, explicitly extend peer policy.
        for i in ((0, 1, 7) if long_halfclose else (1, 7)):
            socks[i].shutdown(socket.SHUT_WR)

        def finish(i):
            r = readers[i]
            got = 0
            h = hashlib.sha256()
            with payload.open('rb') as f:
                f.seek(i * 7919)
                while got < nbody(i):
                    b = r.read(min(32768, nbody(i) - got))
                    want = f.read(len(b))
                    assert b and b == want, (i, got)
                    h.update(b)
                    got += len(b)
            assert r.read(1) == b'' and not socks[i].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), i
            r.close()
            socks[i].close()
            emit(lane=i, source_port=ports[i], bytes=got, wire=len(head(i)) + got, sha256=h.hexdigest(), eof=True)
        with cf.ThreadPoolExecutor(N) as pool:
            fs = [pool.submit(finish, i) for i in range(2, N - 1)]
            for f in fs:
                f.result(22)
        wait(lambda: (D / 'fin-1').exists() and (D / 'slow').exists(), 'residual FIN and slow started')
        last = int((D / 'slow').read_text())
        since = time.monotonic()
        limit = since + 6
        while time.monotonic() - since < 1.35:
            time.sleep(0.025)
            v = int((D / 'slow').read_text())
            assert time.monotonic() < limit and (not (D / 'fin-0').exists()), v
            if v != last:
                last = v
                since = time.monotonic()
        emit(others_finished=N - 3, slow_origin_sent=last, stable_s=time.monotonic() - since, fin_at_origin_lane1=True)
        snap(pid, 'paused')
        # Drain the small FIN tail first; the last neighbor stays live past slow EOF.
        finish(1)
        finish(0)
        (D / 'last').touch()
        finish(N - 1)
        wait(lambda: len(list(D.glob('fin-*'))) == N, 'every origin finished')
        wait(lambda: not owned(peer.pid, PORT), 'all peer→origin closed')
        access = sum(line.split(' accepted ', 1)[1].split()[:1] == [f'tcp:{IP}:{PORT}']
                     for line in (log / 'access.log').read_text().splitlines() if ' accepted ' in line)
        assert access == N, access
        wait(lambda: len(list(Path(f'/proc/{pid}/fd').iterdir())) == idle, 'release all helper FDs')
        snap(pid, 'settled')
        assert origin.poll() is None and client.poll() is None and (peer.poll() is None)
        emit(result='PASS', clients=N, xray_accepts=access, boot_fd=idle)

def strict_body(size, digest, corrupt_digest, accepts):
    """Record last-body-byte and clean EOF separately, then check the hash outside both clocks."""
    buf = memoryview(bytearray(size))
    for i in range(0, size, 4096):  # prefault receiver pages before timing
        buf[i] = 1
    samples = []
    for trial in ([1] if corrupt_digest else ['warmup', 1, 2, 3]):
        previous = accepts()
        with socket.create_connection((IP, 80), timeout=20) as c:
            start = time.perf_counter_ns()
            c.sendall(b'GET /big.bin HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n')
            header = bytearray()
            while b'\r\n\r\n' not in header:
                chunk = c.recv(16384)
                assert chunk and len(header) < 65536, 'truncated/oversize header'
                header.extend(chunk)
            head, first = header.split(b'\r\n\r\n', 1)
            lines = head.split(b'\r\n')
            assert lines[0].split()[1] == b'200'
            assert [int(l.split(b':', 1)[1]) for l in lines[1:] if l.lower().startswith(b'content-length:')] == [size]
            got = len(first)
            assert got <= size
            buf[:got] = first
            while got < size:
                n = c.recv_into(buf[got:min(got + 262144, size)])
                assert n, f'premature EOF after {got}/{size} bytes'
                got += n
            body_end = time.perf_counter_ns()
            assert c.recv(1) == b'' and not c.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), 'extra bytes or socket error'
            eof = time.perf_counter_ns()
        actual = hashlib.sha256(buf).hexdigest()
        wait(lambda: accepts() > previous, 'Xray did not accept GET')
        assert accepts() == previous + 1
        if corrupt_digest:
            assert actual == corrupt_digest and actual != digest, 'corruption not detected'
            emit(result='PASS', rejected='one altered bit', bytes=got, sha256=actual, eof=True)
            return
        assert actual == digest, f'wrong SHA-256: {actual} != {digest}'
        samples.append(dict(sample=trial, bytes=got, sha256=actual, eof=True,
                            body_s=(body_end-start)/1e9, fin_tail_s=(eof-body_end)/1e9,
                            mbit=got*8000/(body_end-start)))
    for sample in samples:
        emit(**sample)
    emit(result='PASS', strict_body=True)


if __name__ == '__main__':
    if (sys.argv[1:] != ['serve'] or not __debug__ or 'VLESS_BULK_PARENT' not in os.environ
            or set(dict(socket.if_nameindex()).values()) != {'lo', 'sv0'}):
        sys.exit('run via vless-bulk-bench-netns.py --get-mode')
    server()
