#!/usr/bin/env python3
"""Run from the repo root: make build/steer build/pkhooks; python3 tests/pool-active-consumer.py build/steer"""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


# Real supervised child, no tunnel/device. Each test packet becomes a write to its event pipe.
CHILD = '''#!/usr/bin/env python3
import os, socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect(os.environ['ACTIVE_TEST_SOCKET'])
s.send(str(os.getpid()).encode())
fd = int(os.environ['STEER_EVENT_FD'])
os.write(fd, b'{"ev":"up"}\\n')
while True:
    data = s.recv(16384)
    if not data: break
    assert os.write(fd, data) == len(data)
'''


def run(binpath, tmp):
    ctl = [str(binpath), 'ctl', '--socket', str(tmp/'ctl')]
    subprocess.run(['sh', 'tests/plugroot.sh', tmp/'plugins', binpath.parent], check=True)
    (tmp/'state').mkdir()
    (tmp/'spec').write_text(json.dumps({'schema': 2, 'from_default': ['127.0.0.0/8'], 'channels': [],
        'outputs': {'b': {'kind': 'interface', 'device': 'wgb', 'obfs': {'mode': 'wg-over-tcp',
            'server': '127.0.0.1:4443', 'listen': '127.0.0.1:5103'}}}}))
    (tmp/'child').write_text(CHILD)
    (tmp/'child').chmod(0o755)
    env = dict(os.environ, STEER_SUPERVISE_EXE=str(tmp/'child'), STEER_PLUGINS_ROOT=str(tmp/'plugins'),
               STEER_PLUGINS_ETC=str(tmp/'etc'), ACTIVE_TEST_SOCKET=str(tmp/'control'))
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server, (tmp/'daemon.log').open('w') as log:
        server.bind(env['ACTIVE_TEST_SOCKET'])
        server.listen(1)
        server.settimeout(20)  # second respawn has a 10 s backoff
        daemon = subprocess.Popen([binpath, 'daemon', '--supervise', '--socket', tmp/'ctl', '--spec', tmp/'spec',
            '--state-dir', tmp/'state', '--allow-uid', str(os.getuid())], env=env, stdout=log, stderr=log)
        serial = 0

        def observe(child, line, want):
            nonlocal serial
            serial += 1
            if line is not None:
                child.sendall(line + b'\n')
            child.sendall(f'{{"ev":"node","n":{serial},"total":999}}\n'.encode())
            deadline = time.monotonic() + 5
            while True:
                reply = json.loads(subprocess.check_output([*ctl, 'helper', 'b'], timeout=5))
                assert reply['code'] == 0, reply
                state = json.loads(reply['stdout'])
                if state.get('node') == serial:
                    break  # FIFO barrier, including when the preceding event must have no effect
                if time.monotonic() >= deadline:
                    raise AssertionError(('event not consumed', serial, state))
                time.sleep(.02)
            assert state['running'] is True and state['up'] is True, state
            got = {k: state[k] for k in ('active', 'active_incomplete', 'active_count') if k in state}
            # JSON comparison distinguishes booleans from integers and absent keys from []/null.
            assert json.dumps(got, sort_keys=True) == json.dumps(want, sort_keys=True), (line, got, want)

        def full(ids):
            return json.dumps({'ev': 'active', 'nodes': ','.join(map(str, ids))}).encode()

        def partial(n):
            return {'active_incomplete': True, 'active_count': n}

        bad = [b'', b'{}', b'{"ev":"active"}', b'{"ev":"active","count":1}',
               b'{"ev":"active","incomplete":1}', b'{"ev":"active","nodes":1}',
               b'{"ev":"active","count":2,"nodes":""}',
               b'{"ev":"active","incomplete":1,"count":1,"nodes":0}',
               b'{"ev":"active","incomplete":1,"count":1,"nodes":""}',
               b'{"ev":"active","incomplete":1,"count":1,"count":2}',
               b'{"ev":"active","incomplete":1,"incomplete":1,"count":1}',
               b'{"ev":"active","nodes":"1","nodes":""}',
               b'{"ev":"node","ev":"active","nodes":""}',
               b'{"ev":"active","nodes":""}bad', b'{"ev":"active","nodes":"",}',
               b'{"ev":"active","nodes":"\\u0000x"}', b'{"ev":"active","nodes":"\\u0131"}',
               b'{"ev":"active","nodes":""}\x00bad']
        for count in ['0', '-1', '65537', '9999999999999999999999', '1.0', '1e0', '+1', '01', '"1"', 'null', 'true']:
            bad.append(f'{{"ev":"active","incomplete":1,"count":{count}}}'.encode())
        for flag in ['0', '2', '-1', '"1"', '01', '+1', 'true', '1.0']:
            bad.append(f'{{"ev":"active","incomplete":{flag},"count":2}}'.encode())
        for csv in [',', '1,', ',1', '1,,2', '00', '01,2', '-1', '1, 2', '2147483648']:
            bad.append(json.dumps({'ev':'active','nodes':csv}).encode())
        pipe_buf = os.pathconf(tmp, 'PC_PIPE_BUF')
        empty = b'{"ev":"active","nodes":""}'
        bad += [empty.ljust(pipe_buf), b'x' * (pipe_buf + 1) + empty]
        try:
            with server.accept()[0] as child:
                pid1 = int(child.recv(32))
                observe(child, None, {})
                ids = list(range(1000))
                observe(child, full(ids), {'active': ids})
                print('ok: initial state absent; full 1000 IDs in real helper response', flush=True)
                marker = b'{"count":65536, "future":"ignored", "ev":"active", "incomplete":1}'
                observe(child, marker, partial(65536))
                for data in bad:
                    observe(child, data, partial(65536))
                print(f'ok: max count, no stale list; {len(bad)} invalid messages preserve count', flush=True)
                ids = [0, 100069, 2147483647]
                observe(child, full(ids), {'active': ids})
                for data in bad:
                    observe(child, data, {'active': ids})
                print(f'ok: full replaces marker; {len(bad)} invalid messages preserve list', flush=True)
                observe(child, b'{"ev":"active","count":1,"incomplete":1}', partial(1))
                observe(child, empty.ljust(pipe_buf - 1), {'active': []})
                observe(child, marker, partial(65536))
                print('ok: count 1 -> known empty -> incomplete (still up)', flush=True)
            with server.accept()[0] as child:
                pid2 = int(child.recv(32)); assert pid2 != pid1
                observe(child, None, {})
                observe(child, full([7]), {'active': [7]})
                print(f'ok: new PID {pid1} -> {pid2} cleared incomplete/count', flush=True)
            with server.accept()[0] as child:
                pid3 = int(child.recv(32)); assert pid3 != pid2
                observe(child, None, {})
                print(f'ok: new PID {pid2} -> {pid3} cleared full snapshot', flush=True)
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=10)
            except subprocess.TimeoutExpired:
                daemon.kill(); daemon.wait(); raise


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='steer-active-ui-') as d:
        run(Path(sys.argv[1]).resolve(), Path(d))
