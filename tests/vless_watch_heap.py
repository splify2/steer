"""Opt-in larger Linux fixture for vless-active-netns.py; uses the ordinary package."""
from collections import Counter
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import shutil
import socket
import subprocess as sp
import sys
import threading
import time


def need(ok, what):
    if not ok:
        raise RuntimeError(what)


def limit(n):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    minimum = n + 256  # N+1 listeners in one Xray, plus bounded in-flight probes/stdio
    if soft != resource.RLIM_INFINITY and soft < minimum:
        need(hard == resource.RLIM_INFINITY or hard >= minimum, f'need RLIMIT_NOFILE >= {minimum}, got {hard}')
        resource.setrlimit(resource.RLIMIT_NOFILE, (minimum, hard))


def destination(n, slot):
    # pl_pick(by=site) mixes the native uint32 holding the network-order IPv4 bytes.
    # Search only for the two test destinations (not one per slot); the independent inbound tag is the oracle.
    for i in range(1, 131071):
        ip = ipaddress.IPv4Address(0x0a9a0000 + i)  # 10.154.0.0/15, outside resolver fake-IP space
        x = int.from_bytes(ip.packed, sys.byteorder)
        x = ((x ^ (x >> 16)) * 0x7feb352d) & 0xffffffff
        x = ((x ^ (x >> 15)) * 0x846ca68b) & 0xffffffff
        if (x ^ (x >> 16)) % n == slot:
            return str(ip)
    raise RuntimeError(f'no deterministic destination for slot {slot}')


def fds(process):
    proc = Path(f'/proc/{process.pid}')
    limits = re.search(r'^Max open files\s+(\S+)\s+(\S+)', (proc/'limits').read_text(), re.M)
    opened = len(list((proc/'fd').iterdir()))
    need(limits[1] == 'unlimited' or opened <= int(limits[1]), 'FD snapshot exceeds the soft limit')
    return {'pid': process.pid, 'open': opened, 'soft': limits[1], 'hard': limits[2]}


def topology(run, peer):
    result = {}
    for name, prefix, expected in [('client', [], {'lo', 'cl0', 'vl'}), ('relay', peer, {'lo', 'sv0'})]:
        def ip(*args):
            return json.loads(run(*prefix, 'ip', '-j', *args, capture_output=True).stdout)
        links = sorted(i['ifname'] for i in ip('link', 'show'))
        defaults = [ip(af, 'route', 'show', 'table', 'all', 'default') for af in ('-4', '-6')]
        need(set(links) == expected and defaults == [[], []], f'{name}: unexpected WAN path: {links}, {defaults}')
        result[name] = {'links': links, 'ipv4_default': defaults[0], 'ipv6_default': defaults[1]}
    return result


def transfer(target, n, label):
    payload = hashlib.shake_256(f'steer/watch/{n}/{label}'.encode()).digest(128 * 1024)
    (Path('/run/origin')/label).write_bytes(payload)
    c = http.client.HTTPConnection(target, 80, timeout=8)
    try:
        c.request('GET', '/' + label, headers={'Connection': 'close'})
        resp = c.getresponse()
        body = resp.read(len(payload) + 1)
        need(resp.status == 200 and body == payload, f'{label}: incomplete or incorrect end-to-end response')
    finally:
        c.close()
    return {'target': target, 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()}


def held_get(sock, label, started):
    # Raw connected socket: no HTTPConnection auto-connect, proxy, retry or pipelining.
    payload = os.urandom(128)
    path = 'held-' + label
    (Path('/run/origin')/path).write_bytes(payload)
    try:
        peer = sock.getpeername()
        sock.sendall(f'GET /{path} HTTP/1.1\r\nHost: {peer[0]}\r\n\r\n'.encode('ascii'))
        with http.client.HTTPResponse(sock) as resp:
            resp.begin()
            token = resp.getheader('X-Origin-Session', '')
            need(resp.status == 200 and not resp.will_close and resp.length == len(payload)
                 and resp.read(len(payload)) == payload and re.fullmatch('[0-9a-f]{32}', token),
                 f'held {label}: invalid keep-alive response or challenge')
    except (OSError, http.client.HTTPException) as exc:
        raise RuntimeError(f'held {label}: existing TCP session failed: {exc}') from exc
    return {'phase': label, 'fd': sock.fileno(), 'local': sock.getsockname(), 'peer': peer,
            'origin_session': token, 'bytes': len(payload), 'sha256': hashlib.sha256(payload).hexdigest(),
            'seconds_since_start': round(time.monotonic() - started, 3)}


def audit_events(path, pipe_buf, n, initial, final):
    # Best-effort transport: validate what was delivered, not how many prefixes/markers survived.
    full = {','.join(map(str, ids)) for ids in (initial, final)}
    counts = Counter()
    full_at_n = marker_at_n = 0
    frame_size = len(json.dumps({'ev': 'active', 'nodes': ','.join(map(str, final))}, separators=(',', ':'))) + 1
    with path.open('rb') as f:
        for line in iter(lambda: f.readline(pipe_buf + 1), b''):
            need(line.endswith(b'\n') and len(line) <= pipe_buf, 'broken frame')
            msg = json.loads(line)
            ev = msg['ev']
            counts[ev] += 1
            need(ev != 'down' and (ev != 'up' or msg.get('watch') == 1), 'spurious down or unwatched up')
            if ev != 'active':
                continue
            if 'incomplete' in msg:
                count = msg.get('count')
                need(type(msg['incomplete']) is int and msg['incomplete'] == 1 and type(count) is int
                     and 0 <= count <= n and 'nodes' not in msg, 'invalid incomplete marker')
                marker_at_n += count == n
            else:
                csv = msg['nodes']
                need(isinstance(csv, str) and re.fullmatch(r'(?:[0-9]+(?:,[0-9]+)*)?', csv), 'invalid active CSV')
                ids = [int(i) for i in csv.split(',')] if csv else []
                need(len(ids) <= n and len(set(ids)) == len(ids) and all(i <= n for i in ids), 'invalid active IDs')
                if len(ids) == n:
                    need(csv in full, 'incorrect full active')
                    full_at_n += 1
    need(counts['hello'] == 1 and counts['up'] == 1, 'missing initial helper identity or watched up')
    return {'pipe_buf': pipe_buf, 'final_frame_bytes_if_full': frame_size, 'received': counts,
            'received_full_at_n': full_at_n, 'received_marker_at_n': marker_at_n}


def exercise(n, logs, helper, xray, rd, access, base, run, wait, peer, started):
    target, head = destination(n, n - 1), destination(n, 0)
    statefile = Path('/run/vl.status.json')
    pipe_buf = os.fpathconf(rd, 'PC_PIPE_BUF')
    capacity = fcntl.fcntl(rd, fcntl.F_GETPIPE_SZ) if hasattr(fcntl, 'F_GETPIPE_SZ') else None
    events = logs/'events.jsonl'
    errors = []

    def drain():
        try:
            with os.fdopen(rd, 'rb') as src, events.open('wb') as dst:
                shutil.copyfileobj(src, dst, 65536)
        except OSError as e:
            errors.append(e)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    for addr in (target, head):
        run(*peer, 'ip', 'addr', 'add', addr + '/32', 'dev', 'lo')
        need(sp.run(['ip', 'route', 'get', addr], capture_output=True).returncode != 0, 'direct origin route exists')
    evidence, data = {}, {}
    probe = re.compile(rb' accepted tcp:(?:1\.1\.1\.1|8\.8\.8\.8):80 \[node-(\d+) (?:>>|->) origin\]')
    user = re.compile(rb' accepted tcp:' + re.escape(target.encode()) + rb':80 \[node-(\d+) (?:>>|->) origin\]')
    pending, seen, via = b'', Counter(), []
    epoch_start = 0

    # One forward cursor. Polling a missing set avoids scanning the history or all slots per probe.
    wait('Xray access log', access.is_file)
    with access.open('rb') as stream:
        def update(missing=None):
            nonlocal pending
            pos = stream.tell() - len(pending)
            lines = (pending + stream.read()).split(b'\n')
            pending = lines.pop()
            for line in lines:
                start = pos
                pos += len(line) + 1
                if start < epoch_start:  # discard a record spanning the cut
                    continue
                m = probe.search(line)
                if m:
                    idx = int(m[1])
                    need(0 <= idx <= n, 'out of range probe')
                    seen[idx] += 1
                    if missing is not None:
                        missing.discard(idx)
                elif (m := user.search(line)):
                    via.append(int(m[1]))

        def new_epoch():
            nonlocal epoch_start
            update()
            epoch_start = stream.tell()
            seen.clear()

        def converge(label, expected):
            missing = expected.difference(seen)
            last_file = None
            verdict = 'ok' if len(expected) == n else 'warn'

            def ready():
                nonlocal last_file
                update(missing)
                if missing or not statefile.is_file():
                    return
                # The producer renames complete files. Do not keep reparsing a large unchanged snapshot.
                with statefile.open('rb') as f:
                    st = os.fstat(f.fileno())
                    key = (st.st_ino, st.st_mtime_ns, st.st_size)
                    if key == last_file:
                        return
                    last_file = key
                    raw = f.read()
                s = json.loads(raw)
                items = s.get('active', [])
                if len(items) != len(expected):
                    return
                ids = [i['index'] for i in items]
                if set(ids) != expected:
                    return
                need(s['pid'] == helper.pid and s['slots'] == s['want'] == n and s['up'] is True
                     and s['by'] == 'site' and all(v['name'] == f'relay-{v["index"]}' for v in items)
                     and [v['verdict'] for v in s['diag'] if v['id'] == 'nodes'] == [verdict], 'inconsistent status')
                (logs/(label + '.json')).write_bytes(raw)
                need(s.get('watch_index') == 'heap', f"{label}: expected watch_index='heap' for pid {helper.pid}, "
                     f"got {s.get('watch_index', '<missing>')!r} ({len(expected)} inbounds probed, up=true)")
                open_fds = {'helper': fds(helper), 'xray': fds(xray)}
                need(open_fds['xray']['open'] >= n + 1, 'fewer Xray FDs than live listeners')
                evidence[label] = {'watch_index': s['watch_index'], 'slots': s['slots'], 'pid': s['pid'],
                                   'distinct_expected_probes': len(expected.intersection(seen)), 'total_probes': sum(seen.values()),
                                   'access_log_bytes': [epoch_start, stream.tell() - len(pending)],
                                   'seconds_since_start': round(time.monotonic() - started, 3),
                                   'fds': open_fds}
                return ids
            return wait(label, ready, 120)

        def user_request(label, idx):
            update()
            start = len(via)
            result = transfer(target, n, label)

            def accepted():
                update()
                return len(via) > start
            wait(label + ' Xray accept', accepted, 5)
            need(via[start:] == [idx], f'{label}: expected inbound {idx}, got {via[start:]}')
            data[label] = {**result, 'inbound': via[start]}

        initial = converge('initial', set(range(n)))
        isolated = topology(run, peer)
        for addr in (target, head):
            run('ip', 'route', 'add', addr + '/32', 'dev', 'vl')
        run('ip', 'netns', 'attach', 'heap-client', '1')
        run('sh', '-ec', '. "$1"; redir_dev heap-client vl', 'sh', Path(__file__).with_name('lib-redir.sh'))
        last = initial[-1]
        user_request('before.bin', last)
        held = []
        with socket.create_connection((head, 80), timeout=8) as sock:
            def checkpoint(label):
                item = held_get(sock, label, started)
                if held:
                    need(all(item[k] == held[0][k] for k in ('fd', 'local', 'peer', 'origin_session')),
                         f'held {label}: client or origin connection changed')
                held.append(item)

            checkpoint('before-cut')
            run('nft', 'add', 'element', 'ip', 'gate', 'off', f'{{ {base+last} }}')
            cut = time.monotonic()
            new_epoch()
            survivors = initial[:-1]
            # Keep BOTH relays blocked until the atomic file proves the tail is absent, not just due.
            need(converge('tail-down', set(survivors)) == survivors, 'unexpected degraded composition')
            checkpoint('tail-down')
            run('nft', 'delete', 'element', 'ip', 'gate', 'off', f'{{ {base+n} }}')
            new_epoch()
            final = converge('replaced', set(survivors) | {n})
            need(survivors + [n] == final, 'a surviving slot moved')
            checkpoint('replaced')
            user_request('after.bin', n)
            checkpoint('after-spare-get')
            recovery = round(time.monotonic() - cut, 3)
    rule = run('nft', 'list', 'chain', 'inet', 'steer_stand_redir', 'out', capture_output=True, text=True).stdout
    need(re.search(r'ip protocol tcp counter packets [1-9]\d* bytes \d+ redirect to :9480', rule),
         'IPv4 kernel REDIRECT not exercised')
    (logs/'redirect.nft').write_text(rule)
    helper.terminate()
    helper.wait(timeout=5)
    reader.join(5)
    need(not reader.is_alive() and not errors, f'event drain failed: {errors}')
    # Count across the entire flushed Xray log (including lines spanning an epoch boundary).
    xray.terminate()
    xray.wait(timeout=5)
    endpoint = f' accepted tcp:{head}:80 '.encode()
    with access.open('rb') as f:
        accepts = [line.rstrip().decode() for line in f if endpoint in line]
    need(len(accepts) == 1 and re.search(rf'\[node-{initial[0]} (?:>>|->) origin\]$', accepts[0]),
         f'held endpoint: expected one Xray accept on {initial[0]}, got {accepts}')
    report = {'held': {'xray_accepts': accepts, 'responses': held}, 'kernel': os.uname().release, 'phases': evidence, 'data': data, 'topology': isolated,
              'events': audit_events(events, pipe_buf, n, initial, final), 'pipe_capacity': capacity,
              'rlimit_nofile': resource.getrlimit(resource.RLIMIT_NOFILE), 'cut_to_verified_s': recovery,
              'runtime_s': round(time.monotonic() - started, 3)}
    (logs/'heap-result.json').write_text(json.dumps(report, indent=2) + '\n')
    print('PASS:', json.dumps(report), flush=True)


if __name__ == '__main__':
    # File origin in the isolated relay namespace. One handler instance per accepted TCP connection.
    from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

    class Origin(SimpleHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def end_headers(self):
            if self.path.startswith('/held-'):
                if not hasattr(self, 'session_id'):
                    self.session_id = os.urandom(16).hex()
                self.send_header('X-Origin-Session', self.session_id)
            super().end_headers()

    ThreadingHTTPServer(('0.0.0.0', 80), Origin).serve_forever()
