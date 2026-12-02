#!/usr/bin/env python3
"""Concurrent verified named HY2 PUTs; invoke via named_hy2_peak.sh (Linux)."""
import argparse
import concurrent.futures as cf
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import socket
import struct
import tempfile
import termios
import threading
import time

from named_hy2_goodput import udp_to
from named_hy2_terminal_test import config, http_header
from prototype_hy2_outbound_test import (certificate, cli_peer, closed_status, core, flow,
                                         free_port, peer_echo_sockets, rejected)
from socks_loopback_test import exact

BLOCK = 32768
PREFIX = 5 * BLOCK  # more than both TX limits; fits a loopback TCP sender's queue
CONTINUE = b'HTTP/1.1 100 Continue\r\n\r\n'


def block(lane, index):
    return hashlib.shake_256(f'named-put-v1:{lane}:{index}'.encode()).digest(BLOCK)


def memory(pid):
    proc = Path(f'/proc/{pid}')
    vals = {row.split(':')[0]: int(row.split()[1]) for row in (proc/'status').read_text().splitlines()
            if row.startswith(('VmRSS:', 'VmHWM:'))}
    vals['rollup'] = next(int(r.split()[1]) for r in (proc/'smaps_rollup').read_text().splitlines()
                          if r.startswith('Rss:'))
    return vals


def fd(pid):
    return len(list(Path(f'/proc/{pid}/fd').iterdir()))


def pressure(socks, via):
    # At plateau OUTQ == OUTQNSD: all transmitted bytes were ACKed by TCP, but
    # a receive window may leave a tail unsent. This accounts only for local
    # SOCKS ingress, NOT QUIC unacked. Sample again at a stable plateau.
    recvq = {}
    for row in Path('/proc/net/tcp').read_text().splitlines()[1:]:
        _, local, remote, state, queues, *_ = row.split()
        if local == f'0100007F:{via:04X}' and state == '01':
            recvq[int(remote.split(':')[1], 16)] = int(queues.split(':')[1], 16)
    sendq = [struct.unpack('i', fcntl.ioctl(s, termios.TIOCOUTQ, bytes(4)))[0] for s in socks]
    unsent = [struct.unpack('i', fcntl.ioctl(s, 0x894B, bytes(4)))[0] for s in socks]  # Linux SIOCOUTQNSD
    return sendq, unsent, [PREFIX - queue - recvq[s.getsockname()[1]] for s, queue in zip(socks, sendq)]


def origin_body(s, lane, count):
    digest = hashlib.sha256()
    with s.makefile('rb') as r:
        for i in range(count):
            buf = r.read(BLOCK)
            assert buf == block(lane, i), ('origin body mismatch', lane, i)
            digest.update(buf)
    reply = digest.hexdigest().encode()
    s.sendall(http_header(len(reply)) + reply); s.shutdown(socket.SHUT_WR)
    return reply.decode()


def finish_put(s, lane, count, digest):
    for i in range(PREFIX // BLOCK, count):
        buf = block(lane, i)
        digest.update(buf); s.sendall(buf)
    value = digest.hexdigest().encode()
    reply = http_header(len(value)) + value
    assert exact(s, len(reply)) == reply and s.recv(1) == b'', ('bad PUT receipt', lane)
    return value.decode()


def run(a, root):
    ca, _, crt, key = certificate(root)
    env = {'STEER_LAB_HY2_TOKEN': 'named-peak', 'STEER_TEST_HY2_CA': str(ca)}
    snap = root / 'probe.txt'
    if a.probe:
        env.update(STEER_TEST_PEAK_FILE=str(snap), STEER_TEST_PEAK_N=str(a.n))
    via = free_port(); n = a.n; cap = a.tx_kib * 1024
    count = a.mib * 1024**2 // BLOCK
    with socket.socket() as listener, cli_peer(a.hysteria_cli, crt, key, env) as (up, peer):
        listener.bind(('127.0.0.1', 0)); listener.listen(n + 1); listener.settimeout(8)
        dest = listener.getsockname()[1]
        with core(a.core, root, config(via, up), extra_env=env,
                  extra_args=('--hy2-outbound-tcp-flows', str(n))) as path:
            pid, st = closed_status(path)
            assert st['capabilities']['spec_v3_hysteria2_tcp_outbound'] and st['hy2TcpFlowsPerOutbound'] == n
            assert Path(f'/proc/{pid}/exe').samefile(a.core) and Path(f'/proc/{peer}/exe').samefile(a.hysteria_cli)
            assert st['activeClients'] == 0
            idle_fd = fd(pid); idle = memory(pid); samples = []; stop = threading.Event()
            phase = 'connect'

            def sampler():
                while not stop.is_set():
                    samples.append((time.monotonic_ns(), phase, memory(pid)))
                    stop.wait(.01)

            with cf.ThreadPoolExecutor(1) as monitor:
                sample = monitor.submit(sampler)
                try:
                    with contextlib.ExitStack() as stack:
                        clients, targets = [], []
                        for lane in range(n):
                            s = stack.enter_context(flow(via, dest)); t = stack.enter_context(listener.accept()[0]); clients.append(s); targets.append(t)
                            s.settimeout(12); t.settimeout(12)
                            hdr = (f'PUT /{lane} HTTP/1.1\r\nHost: local.test\r\nExpect: 100-continue\r\n'
                                   f'Content-Length: {count * BLOCK}\r\nConnection: close\r\n\r\n').encode()
                            s.sendall(hdr); assert exact(t, len(hdr)) == hdr
                            t.sendall(CONTINUE); assert exact(s, len(CONTINUE)) == CONTINUE
                        def owned(expected_fd=None):
                            until = time.monotonic() + 1
                            while True:
                                owner, state = closed_status(path)
                                active = state['activeClients']; assert owner == pid
                                if active == n and (expected_fd is None or fd(pid) == expected_fd): break
                                assert expected_fd is not None and active in (n, n+1) and time.monotonic() < until, (active, n, fd(pid))
                                time.sleep(.005)
                            udp, tcp = sorted(udp_to(pid, up)), sorted(peer_echo_sockets(peer, dest))
                            assert len(udp) == len(tcp) == n and not peer_echo_sockets(pid, dest)
                            return udp, tcp
                        inodes = owned()
                        connected = memory(pid); live_fd = fd(pid)
                        time.sleep(.12)  # let QUIC acknowledge the headers before stopping the peer
                        hashes = [hashlib.sha256() for _ in clients]
                        prefixes = [b''.join(block(i, j) for j in range(PREFIX // BLOCK)) for i in range(n)]
                        fired = threading.Event()

                        def failsafe():
                            fired.set(); os.kill(peer, signal.SIGCONT)
                        guard = threading.Timer(4, failsafe)
                        phase = 'hold'; guard.start()
                        try:
                            os.kill(peer, signal.SIGSTOP)
                            end = time.monotonic() + 1
                            while True:
                                child, status = os.waitpid(peer, os.WUNTRACED | os.WNOHANG)
                                if child:
                                    assert child == peer and os.WIFSTOPPED(status); break
                                assert time.monotonic() < end; time.sleep(.002)
                            begin = time.monotonic_ns()
                            for i, s in enumerate(clients):
                                s.sendall(prefixes[i]); hashes[i].update(prefixes[i])
                            del prefixes
                            end = time.monotonic() + 2.5
                            while True:
                                q, unsent, consumed = pressure(clients, via)
                                if q == unsent and min(consumed) >= cap and (not a.probe or snap.exists()): break
                                assert time.monotonic() < end, ('pressure timeout', q, consumed, snap.exists()); time.sleep(.01)
                            time.sleep(.12)
                            q, unsent, consumed = pressure(clients, via)
                            assert q == unsent and min(consumed) >= cap
                            ts, pending, useful = None, [], []
                            if a.probe:
                                lines = snap.read_text().splitlines(); ts = int(lines[0]); assert len(lines) == n + 1
                                pending, useful = map(list, zip(*(map(int, row.split()) for row in lines[1:])))
                                assert begin <= ts <= time.monotonic_ns() and pending == useful == [cap] * n
                            rejection_start = time.monotonic_ns()
                            rejected(via, dest, n)
                            rejection_ns = time.monotonic_ns() - rejection_start
                            assert rejection_ns < 1_000_000_000, 'waited for an upstream timeout instead of quota refusal'
                            assert owned(live_fd) == inodes and not select.select([listener], [], [], 0)[0]
                            held_fd = fd(pid); plateau = memory(pid); assert held_fd == live_fd
                            resume = time.monotonic_ns()
                        finally:
                            os.kill(peer, signal.SIGCONT); guard.cancel(); guard.join()
                        assert not fired.is_set()
                        phase = 'transfer'
                        with cf.ThreadPoolExecutor(2*n) as jobs:
                            origins = [jobs.submit(origin_body, t, i, count) for i,t in enumerate(targets)]
                            puts = [jobs.submit(finish_put, s, i, count, hashes[i]) for i,s in enumerate(clients)]
                            receipts = [j.result(timeout=30) for j in puts]
                            assert [j.result(timeout=5) for j in origins] == receipts and len(set(receipts)) == n
                    phase = 'drain'; deadline = time.monotonic() + 6
                    while True:
                        active = closed_status(path)[1]['activeClients']; final_fd = fd(pid)
                        if not active and final_fd == idle_fd and not udp_to(pid, up) and not peer_echo_sockets(peer, dest): break
                        assert time.monotonic() < deadline, (active, final_fd, idle_fd); time.sleep(.02)
                    assert not select.select([listener], [], [], 0)[0]
                finally:
                    stop.set(); sample.result(timeout=3)
            return dict(n=n, tx_kib=a.tx_kib, probe=a.probe, core=str(a.core), core_sha256=hashlib.sha256(a.core.read_bytes()).hexdigest(),
                        peer_sha256=hashlib.sha256(a.hysteria_cli.read_bytes()).hexdigest(), netns=os.readlink('/proc/self/ns/net'),
                        cpus=sorted(os.sched_getaffinity(0)), idle=idle, connected=connected, held=plateau, final=memory(pid),
                        fds=[idle_fd,live_fd,held_fd,final_fd], start_ns=begin, probe_ns=ts, resume_ns=resume,
                        useful=useful, buffered=pending, summed_useful=sum(useful) if useful else None,
                        ingress_body_read=consumed, client_outq=q, client_notsent=unsent, full_udp=inodes[0], oracle_target=inodes[1],
                        rejection_ns=rejection_ns, rejected='front door EOF/reset' if n == 32 else 'SOCKS CONNECT REP=1',
                        bytes_per_put=count*BLOCK, receipt_sha256=receipts, memory_samples=samples)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--core', type=Path, required=True); p.add_argument('--hysteria-cli', type=Path, required=True)
    p.add_argument('--n', type=int, required=True, choices=(16,24,32)); p.add_argument('--tx-kib', type=int, required=True, choices=(64,128))
    p.add_argument('--probe', action='store_true'); p.add_argument('--mib', type=int, default=4, choices=(1,2,4,8))
    a = p.parse_args(); a.core = a.core.resolve(strict=True); a.hysteria_cli = a.hysteria_cli.resolve(strict=True)
    if not __debug__ or socket.if_nameindex() != [(1,'lo')] or os.getpid() != 1:
        p.error('requires assertions and the private PID/net/mount namespace launcher')
    with tempfile.TemporaryDirectory(prefix='peak-') as tmp: print(json.dumps(run(a, Path(tmp))))

if __name__ == '__main__': main()
