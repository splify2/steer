#!/usr/bin/env python3
"""Local Linux VLESS/TCP bulk meter (root, ip, nft, /dev/net/tun, curl, local Xray).

  taskset -c 2,3 python3 tests/vless-bulk-bench-netns.py PACKAGE --xray /path/to/xray
  ... --negative --mib 4    # equal-length corruption, both directions must reject
  ... --get-mode strict --mib 128   # last body byte and actual EOF on the same socket
  ... --get-mode mixed             # 24 independent GETs, including a stalled reader
  ... --trace --mib 16      # separate diagnostic, strace only the Steer helper
  ... --netem --mib 16      # fixed egress shaping on both ends of the private veth (needs tc)

One warm-up then three sequential GET/PUT pairs, one stream, one topology. Payload files are on private
/run tmpfs; logs survive in /tmp. No download of dependencies and no host network links.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
NODE, ORIGIN = '10.77.0.1', '203.0.113.7'
UUID = '8f7d3b1a-2c4e-4f60-9a81-b5d7e6c30124'
PEER = ['ip', 'netns', 'exec', 'bulk-peer']
CURL = ['curl', '-q', '--noproxy', '*', '--silent', '--show-error', '--fail', '--http1.1']
NETEM_MBIT = {'cl0': 100, 'sv0': 200}  # client -> Xray, Xray -> client (data and ACKs)
NETEM_MS, NETEM_LIMIT = 5, 1000
NETEM_DESC = (f"cl0 client->Xray {NETEM_MBIT['cl0']} Mbit/s, sv0 Xray->client {NETEM_MBIT['sv0']} Mbit/s; "
              f"{NETEM_MS} ms per egress, limit {NETEM_LIMIT}, no jitter or configured loss")


def wait_for(label, predicate, proc):
    until = time.monotonic() + 60
    while time.monotonic() < until:
        if proc.poll() is not None:
            raise RuntimeError(f'{label}: process exited {proc.returncode}')
        if predicate():
            return
        time.sleep(.025)
    raise RuntimeError(f'timeout: {label}')


def ticks(pid):
    # /proc/PID/stat aggregates all threads. The comm in parentheses may contain spaces.
    fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return [int(fields[i]) for i in (11, 12)]  # utime, stime


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


class DigestMismatch(ValueError):
    pass


def validate(sample, body, size, digest):
    if sample['curl_rc'] != 0:
        raise ValueError(f"curl exit {sample['curl_rc']}")
    code, down, up, elapsed = sample['curl'].split()
    download = sample['direction'] == 'download'
    if (code != '200' or float(elapsed) <= 0 or int(down if download else up) != size
            or sample['body_bytes'] != int(down)):
        raise ValueError(f"bad HTTP status, transfer length or time: {sample['curl']}")
    if download:
        received, actual = body.stat().st_size, sha256(body)
    else:
        count, actual = body.read_text().split()
        received = int(count)
    sample.update(received=received, sha256=actual)
    if received != size:
        raise ValueError(f'receiver counted {received}, expected {size}')
    if actual != digest:
        raise DigestMismatch(f'{actual} != {digest}')
    return size * 8 / float(elapsed) / 1e6  # application payload, decimal Mbit/s


def netem_counters(raw):
    counters = {}
    for dev, mbit in NETEM_MBIT.items():
        roots = [q for q in raw[dev] if q.get('root')]
        if len(roots) != 1 or roots[0]['kind'] != 'netem' or roots[0]['handle'] != '10:':
            raise ValueError(f'{dev}: expected root netem 10:, got {roots}')
        q = roots[0]
        opts = q['options']
        delay, rate = opts.get('delay', {}), opts.get('rate', {})
        # tc JSON uses seconds and bytes/s. Reject extra impairments and nonzero overheads.
        if (opts.get('limit') != NETEM_LIMIT or delay.get('delay') != NETEM_MS / 1000
                or rate.get('rate') != mbit * 125000
                or any(v for k, v in opts.items() if k not in ('limit', 'delay', 'rate'))
                or any(v for k, v in delay.items() if k != 'delay')
                or any(v for k, v in rate.items() if k != 'rate')):
            raise ValueError(f'{dev}: unexpected netem options: {opts}')
        counters[dev] = {k: q[k] for k in ('bytes', 'packets', 'drops')}
    return counters


def validate_netem(sample, size):
    before, after = (netem_counters(sample['qdisc'][k]) for k in ('before', 'after'))
    delta = {dev: {k: v - before[dev][k] for k, v in stats.items()} for dev, stats in after.items()}
    sample['qdisc']['delta'] = delta
    bulk = 'sv0' if sample['direction'] == 'download' else 'cl0'
    for dev, d in delta.items():
        # Counters include overhead/ACKs; veth offload means packets need not be wire frames.
        if d['bytes'] < (size if dev == bulk else 1) or d['packets'] <= 0 or d['drops'] != 0:
            raise ValueError(f"{sample['direction']} {dev}: invalid netem traffic delta: {d}")


def bench(args, log):
    def run(*cmd, **kw):
        return sp.run(cmd, check=True, **kw)

    def start(name, cmd, **env):
        with (log / (name + '.log')).open('wb') as out:
            return sp.Popen(cmd, stdout=out, stderr=out, env={**os.environ, **env})

    def save(name, value):
        (log / name).write_text(json.dumps(value, indent=2) + '\n')

    # PID 1 exiting (also on exception) reaps the entire fixture via namespace teardown.
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda n, _: sys.exit(128 + n))
    run('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    run('ip', 'link', 'set', 'lo', 'up')
    run('ip', 'netns', 'add', 'bulk-peer')
    run('ip', 'netns', 'attach', 'bulk-client', '1')
    run('ip', 'link', 'add', 'cl0', 'type', 'veth', 'peer', 'name', 'sv0', 'netns', 'bulk-peer')
    run('ip', 'addr', 'add', '10.77.0.2/30', 'dev', 'cl0')
    run('ip', 'link', 'set', 'cl0', 'up')
    run(*PEER, 'ip', 'addr', 'add', NODE + '/30', 'dev', 'sv0')
    for dev in ('lo', 'sv0'):
        run(*PEER, 'ip', 'link', 'set', dev, 'up')
    for ip in (ORIGIN, '1.1.1.1', '8.8.8.8'):  # also own the helper's probe destinations
        run(*PEER, 'ip', 'addr', 'add', ip + '/32', 'dev', 'lo')

    ends = {'cl0': [], 'sv0': PEER}
    def qdiscs():
        return {dev: json.loads(run(*ns, 'tc', '-s', '-j', 'qdisc', 'show', 'dev', dev,
                                    capture_output=True).stdout) for dev, ns in ends.items()}

    if args.netem:
        for dev, ns in ends.items():
            run(*ns, 'tc', 'qdisc', 'add', 'dev', dev, 'root', 'handle', '10:', 'netem',
                'limit', str(NETEM_LIMIT), 'delay', f'{NETEM_MS}ms', 'rate', f'{NETEM_MBIT[dev]}mbit')
        raw = qdiscs()
        save('netem-setup.json', {'profile': NETEM_DESC, 'qdisc': raw,
                                  'tc': run('tc', '-V', capture_output=True, text=True).stdout.strip()})
        netem_counters(raw)
        print('netem:', NETEM_DESC, flush=True)

    data = Path('/run/origin')
    data.mkdir()
    origin = start('origin', [*PEER, sys.executable, '-Bu', HERE / 'hy2-targets.py',
                              '--ip', '0.0.0.0', '--dir', data, '--mb', str(args.mib)])
    wait_for('origin ready', lambda: 'targets: ready' in (log / 'origin.log').read_text(), origin)
    payload = data / 'big.bin'
    digest = (data / 'big.sha256').read_text().strip()
    size = args.mib * 1024**2
    if payload.stat().st_size != size or sha256(payload) != digest:
        raise RuntimeError('invalid origin fixture')
    corrupt_digest = None
    if args.negative:
        with payload.open('r+b') as f:
            first = f.read(1)[0]
            f.seek(0)
            f.write(bytes([first ^ 1]))  # both the GET body and the PUT source; same length
        corrupt_digest = sha256(payload)

    url = f'http://{ORIGIN}'
    direct = sp.run([*CURL, '--max-time', '2', '-I', url + '/big.bin'], capture_output=True)
    (log / 'direct-negative.log').write_bytes(f'curl rc={direct.returncode}\n'.encode() + direct.stderr)
    if direct.returncode != 7:  # no route to origin, not merely a bad HTTP response
        raise RuntimeError(f'direct origin control: curl exit {direct.returncode}, expected 7')

    access = log / 'access.log'
    xray_conf = {'log': {'loglevel': 'warning', 'access': str(access)},
                       'inbounds': [{'listen': NODE, 'port': 10443, 'protocol': 'vless',
                                     'settings': {'decryption': 'none', 'clients': [{'id': UUID}]},
                                     'streamSettings': {'network': 'tcp', 'security': 'none'}}],
                       'outbounds': [{'protocol': 'freedom', 'settings': {'finalRules': [{'action': 'allow'}]}}]}
    if args.get_mode == 'mixed-long-halfclose':
        xray_conf['policy'] = {'levels': {'0': {'downlinkOnly': 30}}}
    save('xray.json', xray_conf)
    peer = start('xray', [*PEER, args.xray, 'run', '-c', log / 'xray.json'],
                 GOMAXPROCS=str(len(os.sched_getaffinity(0))))
    wait_for('Xray listener', lambda: run(*PEER, 'ss', '-Hln4t', 'sport = :10443',
             capture_output=True, text=True).stdout, peer)
    sub = Path('/run/sub.txt')
    sub.write_text(f'vless://{UUID}@{NODE}:10443?security=none&type=tcp#bench\n')
    save('vl.json', {'api': '1.5', 'plugin': {'id': 'vless', 'version': 'bench'},
                     'output': {'name': 'vl', 'kind': 'tunnel:vless', 'device': 'vl',
                                'keys': {'subscription': str(sub)}, 'mark': '0x00100000',
                                'mark_mask': '0x0ff00000', 'table': 100, 'sock_mark': '0',
                                'sock_mark_required': False, 'ipv6': False, 'tcp_port': 9480},
                     'paths': {'plugin_state': '/run'}})
    helper = args.pkg / 'plugins/vless/bin/vless'
    client = start('vless', [helper, 'vless', 'vl', '--conf', log / 'vl.json'],
                   LD_LIBRARY_PATH=str(args.pkg), STEER_TUN_THREADS='1')
    status = Path('/run/vl.status.json')
    wait_for('VLESS ready', lambda: status.exists() and json.loads(status.read_text()).get('up') is True, client)
    run('ip', 'route', 'add', ORIGIN + '/32', 'dev', 'vl')
    run('sh', '-ec', '. "$1"; redir_dev bulk-client vl', 'sh', HERE / 'lib-redir.sh')
    save('setup.json', {'cpus': sorted(os.sched_getaffinity(0)), 'kernel': os.uname().release,
                        'xray': run(args.xray, 'version', capture_output=True, text=True).stdout,
                        'curl': run('curl', '-V', capture_output=True, text=True).stdout.splitlines()[0],
                        'binaries': {str(p): sha256(p) for p in (args.xray, helper, args.pkg / 'plugins/net1/lib/libs2p-net.so.1')},
                        'status': json.loads(status.read_text()), 'sha256': digest, 'bytes': size,
                        'hz': os.sysconf('SC_CLK_TCK'), 'route': run('ip', 'route', 'get', ORIGIN, capture_output=True, text=True).stdout})

    roles = {'vless': client, 'xray': peer, 'origin': origin}
    def snapshot():
        return {name: ticks(proc.pid) for name, proc in roles.items()}

    def accepts():
        return sum(line.split(' accepted ', 1)[-1].split()[:1] == [f'tcp:{ORIGIN}:80']
                   for line in access.read_text().splitlines() if ' accepted ' in line)

    if args.get_mode:
        import vless_get_gate as gate
        if args.get_mode == 'strict':
            gate.strict_body(size, digest, corrupt_digest, accepts)
        else:
            gate.mixed(log, client, peer, payload, args.get_mode == 'mixed-long-halfclose')
        return

    scores = []
    pairs = [1] if args.negative or args.trace else ['warmup', 1, 2, 3]
    for pair in pairs:
        for direction in ('download', 'upload'):
            tag = f'{pair}-{direction}'
            tracer = None
            if args.trace:
                tracer = start(tag + '-strace', ['strace', '-ff', '-qq', '-s', '0', '-yy', '-o',
                               log / (tag + '.trace'), '-e', 'trace=%network,read,write,readv,writev,splice', '-p', str(client.pid)])
                def attached():
                    for p in Path(f'/proc/{client.pid}/task').glob('*/status'):
                        if f'TracerPid:\t{tracer.pid}\n' not in p.read_text():
                            return False
                    return True
                wait_for('strace attach', attached, tracer)
            body = Path('/run/response')
            op = [url + '/big.bin'] if direction == 'download' else ['-H', 'Expect:', '-T', payload, url + '/up-sha256']
            command = [*CURL, '--max-time', '120', '-w',
                       '%{stderr}\\n%{http_code} %{size_download} %{size_upload} %{time_total}', *op]
            previous = accepts()
            with body.open('wb') as sink:
                # Don't time first allocation of tmpfs pages. File length alone would now
                # be a false positive; also check curl's inherited fd's actual write offset.
                if direction == 'download':
                    os.posix_fallocate(sink.fileno(), 0, size)
                if args.netem:
                    q_before = qdiscs()
                before = snapshot()
                u0 = resource.getrusage(resource.RUSAGE_CHILDREN)
                result = sp.run(command, stdout=sink, stderr=sp.PIPE, text=True)
                u1 = resource.getrusage(resource.RUSAGE_CHILDREN)
                after = snapshot()
                written = sink.tell()
            if tracer:
                tracer.terminate()
                tracer.wait(timeout=5)
            stderr, _, metrics = result.stderr.rpartition('\n')
            sample = {'direction': direction, 'curl_rc': result.returncode, 'curl': metrics,
                      'stderr': stderr, 'body_bytes': written, 'ticks_before': before, 'ticks_after': after,
                      'curl_cpu_s': [u1.ru_utime - u0.ru_utime, u1.ru_stime - u0.ru_stime]}
            if args.netem:
                sample['qdisc'] = {'before': q_before, 'after': qdiscs()}
            save(tag + '.json', sample)
            if result.returncode:
                raise RuntimeError(f'{tag}: curl exit {result.returncode}: {result.stderr}')
            wait_for('Xray accepted bulk connection', lambda: accepts() > previous, peer)
            sample['accepted_delta'] = accepts() - previous
            if sample['accepted_delta'] != 1:
                raise RuntimeError(f'{tag}: expected exactly one new Xray bulk accept')
            try:
                if args.netem:
                    validate_netem(sample, size)
                speed = validate(sample, body, size, digest)
            except DigestMismatch:
                if not args.negative or sample['sha256'] != corrupt_digest:
                    raise
                print(f'{tag}: rejected corrupt {size}-byte body (curl 0, HTTP 200)', flush=True)
            else:
                if args.negative:
                    raise RuntimeError('corruption incorrectly accepted')
                if not args.trace and pair != 'warmup':
                    hz = os.sysconf('SC_CLK_TCK')
                    cpu = {k: (sum(after[k]) - sum(before[k])) / hz for k in roles}
                    total = sum(cpu.values()) + sum(sample['curl_cpu_s'])
                    scores.append((tag, speed, cpu['vless'] * 1000 / args.mib, total * 1000 / args.mib))
            finally:
                save(tag + '.json', sample)
    for tag, speed, client_ms, total_ms in scores:  # only publish after all requested transfers pass
        print(f'{tag}: {speed:.1f} Mbit/s, CPU ms/MiB: helper {client_ms:.2f}, four processes {total_ms:.2f}')
    print('PASS', 'negative validation' if args.negative else 'syscall diagnostic (not timed)' if args.trace else '3 validated pairs')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('pkg', type=Path)
    ap.add_argument('--xray', type=Path, default=shutil.which('xray'))
    ap.add_argument('--get-mode', choices=('strict', 'mixed', 'mixed-long-halfclose'))
    ap.add_argument('--mib', type=int)
    ap.add_argument('--netem', action='store_true', help='enable fixed netem profile: ' + NETEM_DESC)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument('--negative', action='store_true')
    mode.add_argument('--trace', action='store_true')
    args = ap.parse_args()
    mixed = args.get_mode in ('mixed', 'mixed-long-halfclose')
    if args.mib is None:
        args.mib = 16 if mixed else 256
    if args.get_mode and (not __debug__ or args.netem or args.trace):
        ap.error('GET modes require assertions and unshaped/untraced connections')
    if mixed and (args.negative or args.mib != 16):
        ap.error('mixed modes require a clean 16 MiB origin')
    if args.get_mode == 'strict' and args.mib > 512:
        ap.error('strict buffers at most 512 MiB')
    if not args.xray or not args.xray.is_file() or not 1 <= args.mib <= 1024:
        ap.error('need a local Xray and 1..1024 MiB')
    if len(os.sched_getaffinity(0)) > 2:
        ap.error('run under taskset -c with at most two CPUs (entire fixture)')
    args.pkg, args.xray = args.pkg.resolve(), args.xray.resolve()
    ns = [os.readlink('/proc/self/ns/' + name) for name in ('net', 'mnt')]
    if 'VLESS_BULK_PARENT' not in os.environ:
        log = tempfile.mkdtemp(prefix='vless-bulk-', dir='/tmp')
        print('logs:', log, flush=True)
        os.execvpe('unshare', ['unshare', '--net', '--mount', '--pid', '--fork', '--kill-child', '--mount-proc',
                   '--propagation', 'private', sys.executable, '-B', __file__, *sys.argv[1:]],
                   {'PATH': os.environ['PATH'], 'LC_ALL': 'C', 'HOME': '/run',
                    'VLESS_BULK_PARENT': json.dumps(ns + [log])})
    net, mnt, log = json.loads(os.environ['VLESS_BULK_PARENT'])
    if os.getpid() != 1 or ns[0] == net or ns[1] == mnt or socket.if_nameindex() != [(1, 'lo')]:
        sys.exit('refusing to run outside a fresh private namespace')
    bench(args, Path(log))


if __name__ == '__main__':
    main()
