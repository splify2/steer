#!/usr/bin/env python3
"""One established stream, application body goodput (no handshake or teardown polling). Linux fixture."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from named_hy2_terminal_test import config, http_header, settled
from prototype_hy2_outbound_test import (certificate, cli_peer, control, core, core_pid, flow,
                                         free_port, peer_echo_sockets, proc_stats)


MIB = 1 << 20


def netem(delay_ms):
    """Verify the runner's IPv4/UDP-only shaper outside the transfer timer."""
    def tc(*args):
        return json.loads(subprocess.check_output(['tc', '-j', *args], timeout=3))
    queues = tc('-s', 'qdisc', 'show', 'dev', 'lo')
    if delay_ms == 0:
        assert len(queues) == 1 and queues[0]['kind'] == 'noqueue', queues
        return None
    root, = [v for v in queues if v.get('root')]
    q, = [v for v in queues if v['kind'] == 'netem']
    assert len(queues) == 2 and root['kind'] == 'prio' and root['handle'] == '1:', queues
    assert root['options']['priomap'] == [0] * 16 and q['parent'] == '1:3' and q['handle'] == '30:', queues
    opts = q['options']
    assert opts['delay']['delay'] == delay_ms / 1000 and not opts['delay'].get('jitter'), opts
    assert not (set(opts) - {'limit', 'delay', 'ecn', 'gap'}) and not opts.get('ecn') and not opts.get('gap'), opts
    rule, = [r for r in tc('filter', 'show', 'dev', 'lo', 'parent', '1:') if 'flowid' in r.get('options', {})]
    opt = rule['options']
    match = opt['match']
    assert (rule['protocol'], rule['kind'], opt['flowid'], match['off'],
            int(match['mask'], 16), int(match['value'], 16)) == ('ip', 'u32', '1:3', 8, 0xff0000, 0x110000), rule
    return {k: q[k] for k in ('bytes', 'packets', 'drops')}


def udp_to(pid, port):
    inodes = set()
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            inodes.add(os.readlink(fd))
        except FileNotFoundError:
            continue
    return [r[9] for row in Path('/proc/net/udp').read_text().splitlines()[1:] if
            (r := row.split())[2] == f'0100007F:{port:04X}' and f'socket:[{r[9]}]' in inodes]


def check_body(reader, body, *, report_mismatch=False):
    view = memoryview(body)
    digest = hashlib.sha256()
    count, mismatch = 0, None
    while count < len(view):
        chunk = reader.read(min(65536, len(view) - count))
        assert chunk, f'early EOF at {count}'
        part = view[count:count + len(chunk)]
        if chunk != part and mismatch is None:
            if not report_mismatch:
                raise AssertionError(f'body mismatch in block at {count}')
            mismatch = count + next(i for i, b in enumerate(chunk) if b != part[i])
        digest.update(chunk)
        count += len(chunk)
    return digest.hexdigest(), mismatch


def corrupt(body, offset):
    wire = bytearray(body)
    wire[offset] ^= 1
    return wire


def transfer(method, body, expected, sock, target, inject=False):
    """For PUT wait for the origin's digest receipt; for GET consume clean EOF."""
    framing = 'Transfer-Encoding: chunked' if method == 'PUT' else 'Content-Length: 0'
    chunk_size = f'{len(body):x}\r\n'.encode()
    chunk_end = b'\r\n0\r\n\r\n'
    request = (f'{method} /body HTTP/1.1\r\nHost: local.test\r\n{framing}\r\n'
               'Connection: close\r\n\r\n').encode()
    receipt = expected.encode()
    response = http_header(len(body) if method == 'GET' else len(receipt))
    wire = body
    if inject:
        offset = len(body) // 2 + 123
        wire = corrupt(body, offset)
        bad_sha = hashlib.sha256(wire).hexdigest()
        assert bad_sha != expected

    def rejection(position, digest):
        msg = f'{position} {digest}'.encode()
        return http_header(len(msg)).replace(b'200 OK', b'422 Unprocessable Content', 1) + msg

    def origin():
        try:
            with target.makefile('rb') as r:
                assert r.read(len(request)) == request
                if method == 'PUT':
                    assert r.read(len(chunk_size)) == chunk_size
                    digest, mismatch = check_body(r, body, report_mismatch=inject)
                    assert r.read(len(chunk_end)) == chunk_end
                    if mismatch is None:
                        assert digest == expected
                        target.sendall(response + digest.encode())
                    else:
                        # Complete the upload and reply with the receiver's evidence;
                        # a reset, early EOF or unrelated HTTP error isn't a pass.
                        target.sendall(rejection(mismatch, digest))
                else:
                    target.sendall(response)
                    target.sendall(wire)
        finally:
            target.shutdown(socket.SHUT_WR)

    with concurrent.futures.ThreadPoolExecutor(1) as pool, sock.makefile('rb') as r:
        worker = pool.submit(origin)
        start = time.monotonic_ns()
        sock.sendall(request)
        if method == 'PUT':
            sock.sendall(chunk_size)
            sock.sendall(wire)
            sock.sendall(chunk_end)
        if inject and method == 'PUT':
            proof = rejection(offset, bad_sha)
            assert r.read(len(proof)) == proof, 'missing exact origin integrity rejection'
        else:
            if r.read(len(response)) != response:
                worker.result(timeout=5)
                raise AssertionError('invalid or truncated HTTP response')
            if method == 'GET':
                verdict = check_body(r, body, report_mismatch=inject)
                assert verdict == ((bad_sha, offset) if inject else (expected, None)), 'unexpected GET integrity verdict'
            else:
                assert r.read(len(receipt)) == receipt
        assert r.read(1) == b'', 'extra bytes after response'
        elapsed = (time.monotonic_ns() - start) / 1e9
        worker.result(timeout=5)
    if inject:
        return dict(offset=offset, received_sha256=bad_sha, rejected_by='origin' if method == 'PUT' else 'client')
    return elapsed


def hwm(pid):
    return next(int(line.split()[1]) for line in Path(f'/proc/{pid}/status').read_text().splitlines()
                if line.startswith('VmHWM:'))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--core', type=Path, required=True)
    p.add_argument('--hysteria-cli', type=Path, required=True)
    p.add_argument('--mib', type=int, default=16)
    p.add_argument('--repeat', type=int, default=3)
    p.add_argument('--direct-control', action='store_true')
    p.add_argument('--tcp-limit', choices=(16, 24, 32), type=int, default=16)
    p.add_argument('--integrity-negative', choices=('PUT', 'GET'),
                   help='only inject one wrong body byte and require an exact receiver verdict; no rate')
    p.add_argument('--udp-delay-ms', type=int, required=True)
    a = p.parse_args()
    if not __debug__ or not (1 <= a.mib <= 64 and 1 <= a.repeat <= 10):
        p.error('requires assertions, 1..64 MiB bodies, and 1..10 trials')
    if a.integrity_negative and a.direct_control:
        p.error('integrity control runs only on the named path')
    assert socket.if_nameindex() == [(1, 'lo')], 'use named_hy2_goodput.sh in a private namespace'
    full, cli = a.core.resolve(strict=True), a.hysteria_cli.resolve(strict=True)
    payload = {m: hashlib.shake_256(('named-hy2-goodput-v1:' + m).encode()).digest(a.mib * MIB)
               for m in ('PUT', 'GET')}
    digests = {m: hashlib.sha256(b).hexdigest() for m, b in payload.items()}
    with tempfile.TemporaryDirectory(prefix='hy2-goodput-') as tmp, socket.socket() as listener:
        root = Path(tmp)
        ca, _, crt, key = certificate(root)
        env = {'STEER_LAB_HY2_TOKEN': 'goodput-test', 'STEER_TEST_HY2_CA': str(ca)}
        listener.bind(('127.0.0.1', 0)); listener.listen(); listener.settimeout(8)
        dest = listener.getsockname()[1]
        with cli_peer(cli, crt, key, env) as (up, oracle):
            via = free_port(); doc = config(via, up)
            direct = doc['inbounds']['direct']['listen']['port']
            with core(full, root, doc, extra_env=env,
                      extra_args=('--hy2-outbound-tcp-flows', str(a.tcp_limit))) as ctl:
                status = control(ctl, 'STATUS')[1]
                assert status['capabilities']['spec_v3_hysteria2_tcp_outbound']
                assert status.get('hy2TcpFlowsPerOutbound', 16) == a.tcp_limit
                pid = core_pid(ctl)  # reads control EOF before sampling idle FDs
                assert Path(f'/proc/{pid}/exe').samefile(full) and Path(f'/proc/{oracle}/exe').samefile(cli)
                idle = proc_stats(pid)['fd']
                print(json.dumps(dict(core=str(full), hysteria=str(cli), core_sha256=hashlib.sha256(full.read_bytes()).hexdigest(),
                                      cli_sha256=hashlib.sha256(cli.read_bytes()).hexdigest(), core_pid=pid, oracle_pid=oracle,
                                      tcp_limit=a.tcp_limit, cpus=sorted(os.sched_getaffinity(0)), netns=os.readlink('/proc/self/ns/net'), idle_fd=idle, idle_hwm_kib=hwm(pid))), flush=True)
                routes = (['direct'] if a.direct_control else []) + ['named'] * a.repeat
                for i, route in enumerate(routes):
                    for method in ((a.integrity_negative,) if a.integrity_negative else ('PUT', 'GET')):
                        with flow(via if route == 'named' else direct, dest) as sock, listener.accept()[0] as target:
                            sock.settimeout(15); target.settimeout(15)
                            udp = udp_to(pid, up)
                            proxied = peer_echo_sockets(oracle, dest)
                            bypass = peer_echo_sockets(pid, dest)
                            named = int(route == 'named')
                            assert (len(udp), len(proxied), len(bypass)) == (named, named, 1 - named)
                            before = netem(a.udp_delay_ms)
                            result = transfer(method, payload[method], digests[method], sock, target, bool(a.integrity_negative))
                            after = netem(a.udp_delay_ms)
                            counters = {k: after[k]-v for k, v in before.items()} if before else {}
                            if counters:
                                assert min(counters.values()) >= 0 and not counters['drops'], counters
                                if named:
                                    assert counters['bytes'] >= len(payload[method]) and counters['packets'] > 0, counters
                        settled(ctl, pid, idle)
                        metric = dict(integrity_negative=result) if a.integrity_negative else dict(seconds=result, MiB_s=a.mib/result)
                        print(json.dumps(dict(**metric, route=route, trial=i, method=method, bytes=len(payload[method]), sha256=digests[method],
                                              udp_delay_ms=a.udp_delay_ms, netem_delta=counters,
                                              full_quic=udp, oracle_target=sorted(proxied), full_target=sorted(bypass),
                                              core_after=proc_stats(pid), cumulative_hwm_kib=hwm(pid))), flush=True)


if __name__ == '__main__':
    main()
