"""Private initramfs fixture for a v3 managed SOCKS listener, invoked by store_power_test."""
import copy
import json
import os
from pathlib import Path
import socket
import sys
import time

from prototype_test import control, core, roundtrip, socks_flow
from socks_loopback_test import connect, greeting, request, response, server

STATE = Path('/disk/state')
BINARY = '/steer-prototype'
PORT = 19899
OLD = {
    'version': 3,
    'plugin_remotes': {'local': {'url': 'https://github.com/splify2/steer-protocols',
                                  'trust': 'steer-linked-prototype-v1'}},
    'plugins': {'first': {'remote': 'local', 'package': 'steer-protocols', 'version': '0.0.0'}},
    'inbounds': {'in': {'plugin': 'socks:first', 'listen': {'address': '127.0.0.1', 'port': PORT},
                        'options': {}}},
    'outbounds': {'d': {'type': 'direct', 'flow': ['stream']}, 'b': {'type': 'block'}},
    'routing': {'default': 'd', 'rules': []},
}
NEW = copy.deepcopy(OLD)
NEW['routing']['default'] = 'b'


def prepare(phase):
    STATE.mkdir(mode=0o700)
    env = {'STEER_TEST_STORE_CUT': phase, 'STEER_TEST_FAIL_STORE_PATH': str(STATE),
           'STEER_TEST_STORE_ARMED': '/armed', 'STEER_TEST_STORE_STOP': '/stopped',
           'LD_PRELOAD': '/store-fault.so'}
    with core(BINARY, '/run', OLD, state_directory=STATE, extra_env=env) as path:
        assert control(path, 'GET')[1]['document'] == OLD
        # The previous generation and its parent directory predate the failure.
        os.sync()
        Path('/armed').touch()
        with socket.socket(socket.AF_UNIX) as ctl:
            ctl.settimeout(8)
            ctl.connect(str(path))
            body = json.dumps(NEW).encode()
            ctl.sendall(f'APPLY 1 {len(body)}\n'.encode() + body)
            deadline = time.monotonic() + 8
            while not Path('/stopped').exists():
                assert time.monotonic() < deadline, 'missing storage barrier'
                time.sleep(.002)
            ctl.setblocking(False)
            try:
                reply = ctl.recv(1)
            except BlockingIOError:
                pass
            else:
                raise RuntimeError(f'unexpected reply or EOF before crash: {reply!r}')
            print('STORE-CUT', phase, flush=True)
            time.sleep(60)
            raise RuntimeError('guest survived the cut')


def recover(phase):
    saved = json.loads((STATE / 'config.json').read_bytes())
    allowed = {'written': (1,), 'prepared': (1,), 'renamed': (1, 2), 'synced': (2,)}
    revision = saved['revision']
    assert revision in allowed[phase], saved
    expected = OLD if revision == 1 else NEW
    assert saved == {'format': 'steer-spec-v3', 'revision': revision, 'document': expected}
    with core(BINARY, '/run', 'invalid fallback', STATE, revision) as path, server() as target:
        status, current = control(path, 'GET')
        assert status == 200 and current['revision'] == revision and current['document'] == expected
        assert current['persistence'] and not current['durability_uncertain']
        assert control(path, 'APPLY', NEW, revision + 1)[0] == 409
        if revision == 1:
            with socks_flow(PORT, target) as sock:
                roundtrip(sock, b'ext4-recovered')
        else:
            with connect(PORT) as sock:
                greeting(sock)
                sock.sendall(request(target))
                assert response(sock) == 2
        status, applied = control(path, 'APPLY', NEW if revision == 1 else OLD, revision)
        assert status == 200 and applied['revision'] == revision + 1
        assert json.loads((STATE / 'config.json').read_bytes())['revision'] == revision + 1
    print('Recovered revision', revision, flush=True)
    print('STORE-PASS', phase, flush=True)


if __name__ == '__main__':
    assert __debug__ and os.getpid() != 1 and Path('/.power-test').is_file()
    mode, phase = sys.argv[1:]
    {'cut': prepare, 'recover': recover}[mode](phase)
