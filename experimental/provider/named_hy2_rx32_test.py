#!/usr/bin/env python3
"""Gate 32 named Full GETs; barrier snapshots, NOT a throughput benchmark."""
import argparse
import concurrent.futures
import contextlib
import hashlib
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time

import named_hy2_terminal_test as t
from named_hy2_goodput import netem, udp_to
from prototype_hy2_outbound_test import closed_status

N, W = 32, 65536


def emit(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def owners(pid, ports):
    """Established sockets terminating at our uniquely identified origin ports."""
    owned = set()
    root = Path('/proc') / str(pid)
    for fd in (root / 'fd').iterdir():
        try:
            owned.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    found = []
    for table in ('tcp', 'tcp6'):
        for row in (root / 'net' / table).read_text().splitlines()[1:]:
            c = row.split()
            port = int(c[2].split(':')[1], 16)
            if c[3] == '01' and port in ports and f'socket:[{c[9]}]' in owned:
                found.append(port)
    return sorted(found)


def snap(ctl, pid, phase, live):
    end = time.monotonic() + 5
    while True:
        who, status = closed_status(ctl)
        assert who == pid and status['hy2TcpFlowsPerOutbound'] == N
        if status['activeClients'] == live:
            break
        assert time.monotonic() < end, (phase, status['activeClients'], live)
        time.sleep(.02)
    proc = Path('/proc') / str(pid)
    fields = {}
    for path in ('smaps_rollup', 'status'):
        for line in (proc / path).read_text().splitlines():
            key, _, val = line.partition(':')
            if key in ('Rss', 'Pss', 'Private_Dirty', 'Anonymous', 'VmHWM'):
                value, unit = val.split()
                assert unit == 'kB'
                fields[key] = int(value)
    fd = len(list((proc / 'fd').iterdir()))
    emit(phase=phase, live=live, fd=fd, KiB=fields)
    return fd


def audit(args, ports, phase, totals):
    if not args.diag:
        return
    records = {port: {} for port in ports}
    for line in args.events.read_text().splitlines():
        port, tag, value = line.split(); r = records[int(port)]
        assert tag not in r, (port, tag)
        r[tag] = int(value)
    grants = attempts = denials = rings = base = 0
    for i, port in enumerate(ports):
        r = records[port]; base += r['object']; rings += r.get('ring', 0)
        adaptive = args.diag == 'adaptive'
        assert 'ring' not in r
        allowed = adaptive and args.case == 'long' and phase != 'open'
        denied = allowed and args.oom and i == 1
        expect = {'object'}
        if allowed:
            expect |= {'before_attempt_read', 'cross_read'}
            assert r['before_attempt_read'] < W <= r['cross_read']
            if denied:
                expect.add('deny'); assert r['deny'] == W
            else:
                expect |= {'grow_alloc', 'grant'}
                assert r['grow_alloc'] == W and r['grant'] == W
        if phase == 'end':
            expect |= {'destroy', 'eof'}
            assert r['destroy'] == r['eof'] == totals[i]
        assert set(r) == expect, (phase, i, r, expect)
        grants += 'grant' in r; attempts += 'cross_read' in r; denials += 'deny' in r
    emit(audit=phase, grants=grants, attempts=attempts, denied=denials,
         initial_objects=base, separate_initial_rings=rings, ring_delta_bytes=grants*W)


def run(args, root):
    ca, _, crt, key = t.certificate(root)
    env = {'STEER_LAB_HY2_TOKEN': 'bounded-test', 'STEER_TEST_HY2_CA': str(ca)}
    long = args.case == 'long'
    with contextlib.ExitStack() as stack:
        enter = stack.enter_context
        def sock():
            return enter(socket.socket())
        listeners, ports = [], []
        for i in range(N):
            s = sock(); s.bind(('127.0.0.1', 0)); s.listen(1); s.settimeout(8)
            listeners.append(s); ports.append(s.getsockname()[1])
        if args.diag:
            with args.events.open('x'):
                pass
            env.update(RX32_EVENTS=str(args.events), RX32_OOM_PORT=str(ports[1] if args.oom else 0))
        via = t.free_port(); up, oracle = enter(t.cli_peer(args.hysteria_cli, crt, key, env))
        ctl = enter(t.core(args.core, root, t.config(via, up), extra_env=env,
                           extra_args=('--hy2-outbound-tcp-flows', str(N))))
        pid = t.core_pid(ctl); idle = snap(ctl, pid, 'boot', 0)
        clients, readers, origins = [], [], []
        for i, listener in enumerate(listeners):
            c = sock()
            if long and i == 0:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            t.connect(c, via, ports[i]); c.settimeout(18); clients.append(c)
            readers.append(enter(c.makefile('rb')))
            s = enter(listener.accept()[0]); s.settimeout(18); origins.append(s)
            if long and i == 0:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16384)
        aff = os.sched_getaffinity(0)
        assert 0 < len(aff) <= 2 and aff == os.sched_getaffinity(pid) == os.sched_getaffinity(oracle)
        assert owners(oracle, ports) == sorted(ports) and not owners(pid, ports) and len(udp_to(pid, up)) == N
        emit(route='owned ESTABLISHED', cli_target=N, core_target=0, core_udp_to_cli=N, cpus=sorted(aff))
        fd32 = snap(ctl, pid, 'open32', N); assert fd32 == idle + 2*N
        audit(args, ports, 'open', [])
        # Unique lane data; the first phase deliberately withholds the tail and FIN of every response.
        sizes = [(16 << 20 if i == 0 else 384 << 10)+i if long else 8192+i for i in range(N)]
        prefixes = [4*W if long else n-1 for n in sizes]
        bodies = [hashlib.shake_256(f'rx32/lane/{i}'.encode()).digest(n) for i, n in enumerate(sizes)]
        sums = [hashlib.sha256() for _ in ports]
        headers = [t.http_header(n) for n in sizes]
        totals = [n + len(h) for n, h in zip(sizes, headers)]
        p = enter(concurrent.futures.ThreadPoolExecutor(N*2))
        requests = [f'GET /{i} HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n'.encode() for i in range(N)]

        def consume(i, a, end):
            while a < end:
                b = readers[i].read(min(65536, end-a))
                assert b and b == memoryview(bodies[i])[a:a+len(b)], ('body', i, a)
                sums[i].update(b); a += len(b)

        def warm_origin(i):
            assert t.exact(origins[i], len(requests[i])) == requests[i]
            origins[i].sendall(headers[i]); origins[i].sendall(memoryview(bodies[i])[:prefixes[i]])

        def warm_client(i):
            clients[i].sendall(requests[i]); assert readers[i].read(len(headers[i])) == headers[i]
            consume(i, 0, prefixes[i])

        warm = [p.submit(fn, i) for fn in (warm_origin, warm_client) for i in range(N)]
        for f in warm:
            f.result(20)
        assert snap(ctl, pid, 'prefix32', N) == fd32
        audit(args, ports, 'prefix', totals)
        progress = [0]; started = threading.Event()

        def finish_origin(i):
            v = memoryview(bodies[i]); at = prefixes[i]
            while at < len(v):
                end = min(at + 32768, len(v)); chunk = v[at:end]
                if args.bad_byte and i == 11 and end == len(v):
                    chunk = bytes(chunk[:-1]) + bytes([chunk[-1] ^ 1])
                if i == 0: started.set()
                origins[i].sendall(chunk); at = end
                if i == 0: progress[0] = at
            origins[i].shutdown(socket.SHUT_WR)

        def finish_client(i):
            consume(i, prefixes[i], sizes[i]); assert readers[i].read(1) == b'', ('not EOF', i)
            sha = sums[i].hexdigest(); want = hashlib.sha256(bodies[i]).hexdigest()
            assert sha == want and clients[i].getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 0
            readers[i].close(); clients[i].close()
            emit(lane=i, target_port=ports[i], body_len=sizes[i], sha256=sha, expected=want, eof=True)

        # Keep sentinel 31 open without FIN until even the paused lane has drained.
        writers = [p.submit(finish_origin, 0)]
        assert started.wait(3)  # lane 0 is writing before we release any neighbor's tail
        writers.extend(p.submit(finish_origin, i) for i in range(1, N-1))
        peers = [p.submit(finish_client, i) for i in range(1, N-1)]
        for f in peers + writers[1:]:
            f.result(20)
        if long:
            snap(ctl, pid, 'slow_and_sentinel', 2)
            limit = time.monotonic()+5; since = time.monotonic(); last = progress[0]
            while time.monotonic()-since < .65:
                time.sleep(.025)
                assert time.monotonic() < limit and not writers[0].done(), ("slow origin not backpressured", progress[0], writers[0].done())
                if last != progress[0]: last = progress[0]; since = time.monotonic()
            assert prefixes[0] <= last < sizes[0]
            emit(slow_writer_pending=True, completed_origin_bytes=last, paused_stable_s=time.monotonic()-since,
                 other_verified=30, sentinel_open=True)
        finish_client(0); writers[0].result(3)
        snap(ctl, pid, 'sentinel', 1)
        finish_origin(N-1); finish_client(N-1)
        t.settled(ctl, pid, idle)
        assert snap(ctl, pid, 'settled', 0) == idle and not udp_to(pid, up)
        audit(args, ports, 'end', totals)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    for flag in ('core', 'hysteria-cli'): ap.add_argument('--'+flag, type=Path, required=True)
    ap.add_argument('--case', choices=('short','long'), required=True)
    ap.add_argument('--diag', choices=('fixed','adaptive')); ap.add_argument('--events', type=Path)
    ap.add_argument('--oom', action='store_true'); ap.add_argument('--bad-byte', action='store_true')
    args = ap.parse_args()
    if not __debug__ or socket.if_nameindex() != [(1, 'lo')]: ap.error('requires assertions and loopback-only netns')
    if bool(args.diag) != bool(args.events) or (args.oom and (args.diag, args.case) != ('adaptive', 'long')):
        ap.error('invalid diagnostic options')
    before = netem(4)
    with tempfile.TemporaryDirectory(prefix='rx32-') as tmp: run(args, Path(tmp))
    after = netem(4)
    assert after['bytes'] > before['bytes'] and after['packets'] > before['packets'] and not after['drops'], after
    emit(result='PASS', lanes=N, case=args.case, diag=args.diag, oom=args.oom)
