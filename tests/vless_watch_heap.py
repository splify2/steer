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


def tail_destination(n):
    # pl_pick(by=site) mixes the native uint32 holding the network-order IPv4 bytes.
    # Search for ONE destination (not one per slot); the independent inbound tag is the oracle.
    for i in range(1, 131071):
        ip = ipaddress.IPv4Address(0x0a9a0000 + i)  # 10.154.0.0/15, outside resolver fake-IP space
        x = int.from_bytes(ip.packed, sys.byteorder)
        x = ((x ^ (x >> 16)) * 0x7feb352d) & 0xffffffff
        x = ((x ^ (x >> 15)) * 0x846ca68b) & 0xffffffff
        if (x ^ (x >> 16)) % n == n - 1:
            return str(ip)
    raise RuntimeError('no deterministic tail destination')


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
    target = tail_destination(n)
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
    run(*peer, 'ip', 'addr', 'add', target + '/32', 'dev', 'lo')
    need(sp.run(['ip', 'route', 'get', target], capture_output=True).returncode != 0, 'direct origin route exists')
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

        def converge(label, expected):
            missing = expected.difference(seen)

            def ready():
                update(missing)
                if missing or not statefile.is_file():
                    return
                raw = statefile.read_bytes()  # producer renames a complete file atomically
                s = json.loads(raw)
                items = s.get('active', [])
                if len(items) != n:
                    return
                ids = [i['index'] for i in items]
                if set(ids) != expected:
                    return
                need(s['pid'] == helper.pid and s['slots'] == s['want'] == n and s['up'] is True
                     and s['by'] == 'site' and all(v['name'] == f'relay-{v["index"]}' for v in items)
                     and [v['verdict'] for v in s['diag'] if v['id'] == 'nodes'] == ['ok'], 'inconsistent status')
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
        run('ip', 'route', 'add', target + '/32', 'dev', 'vl')
        run('ip', 'netns', 'attach', 'heap-client', '1')
        run('sh', '-ec', '. "$1"; redir_dev heap-client vl', 'sh', Path(__file__).with_name('lib-redir.sh'))
        last = initial[-1]
        user_request('before.bin', last)
        run('nft', '-f', '-', input=(f'add element ip gate off {{ {base+last} }}\n'
                                     f'delete element ip gate off {{ {base+n} }}\n').encode())
        # New evidence epoch: no survivor may pass on its pre-cut probe. Reserve was previously blocked.
        update()
        epoch_start = stream.tell()
        seen.clear()
        cut = time.monotonic()
        final = converge('replaced', set(initial[:-1]) | {n})
        need(initial[:-1] + [n] == final, 'a surviving slot moved')
        user_request('after.bin', n)
        recovery = round(time.monotonic() - cut, 3)
    rule = run('nft', 'list', 'chain', 'inet', 'steer_stand_redir', 'out', capture_output=True, text=True).stdout
    need(re.search(r'ip protocol tcp counter packets [1-9]\d* bytes \d+ redirect to :9480', rule),
         'IPv4 kernel REDIRECT not exercised')
    (logs/'redirect.nft').write_text(rule)
    helper.terminate()
    helper.wait(timeout=5)
    reader.join(5)
    need(not reader.is_alive() and not errors, f'event drain failed: {errors}')
    report = {'kernel': os.uname().release, 'phases': evidence, 'data': data, 'topology': isolated,
              'events': audit_events(events, pipe_buf, n, initial, final), 'pipe_capacity': capacity,
              'rlimit_nofile': resource.getrlimit(resource.RLIMIT_NOFILE), 'cut_to_verified_s': recovery,
              'runtime_s': round(time.monotonic() - started, 3)}
    (logs/'heap-result.json').write_text(json.dumps(report, indent=2) + '\n')
    print('PASS:', json.dumps(report), flush=True)
