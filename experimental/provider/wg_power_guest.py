"""Private initramfs fixture. Only the scratch ext4 survives a power cut."""
import base64
import json
import os
from pathlib import Path
import socket
import sys
import time

from kernel_wg_owned_stage_test import child, intent, line, run
from prototype_test import control
from prototype_wg_apply_test import AWG, DEVICE, HEADERS, owned, guards, peer_config, traffic

STATE = Path('/disk/state')
JOURNAL = STATE / 'wg-journal'
CONFIG = STATE / 'config.json'


def key(seed):
    # Deterministic lab peers. Keep the private inputs off the scratch disk.
    return base64.b64encode(bytes(range(seed, seed + 32))).decode()


def config(index):
    prefix = f'10.20{index}.0'
    doc = intent(run('wg', 'pubkey', input=key(32)).strip(), 30000 + index, prefix)
    options = doc['inbounds']['vpn']['options']
    if AWG:
        options['awg_headers'] = HEADERS
    options['addresses'] = [prefix + '.1/24']
    options['peers'][0]['allowed_ips'] = [prefix + '.2/32']
    doc['routing']['default'] = 'local-output'
    doc['outbounds'] = {'local-output': {'type': 'direct', 'flow': ['device']}}
    return doc


def start(name, restore=True, **extra):
    flag = ['--restore-on-boot'] if restore else []
    env = dict(os.environ, STEER_WG_TEST_KEY=key(1), STEER_WG_TEST_PSK=key(64))
    env.update(extra)
    return child('/core', '--wg-netns-profile', '--control', '/run/' + name,
                 '--state-dir', str(STATE), *flag, env=env, pass_fds=(3,))


def cut(phase):
    JOURNAL.mkdir(mode=0o700, parents=True)
    with start('first') as proc:
        assert json.loads(line(proc).removeprefix('READY '))['revision'] == 0
        assert control('/run/first', 'APPLY', config(1), 0)[0] == 200
        proc.terminate()
        assert proc.wait(timeout=5) == 0
    Path('/disk/prior').write_text(json.dumps([next(iter(owned())), next(iter(guards()))]))
    os.sync()
    with start('cut', STEER_TEST_WG_COMMIT_CRASH=phase, STEER_TEST_WG_STOP='/run/stopped',
               LD_PRELOAD='/fault.so') as proc, socket.socket(socket.AF_UNIX) as ctl:
        assert json.loads(line(proc).removeprefix('READY '))['runtimeReady']
        ctl.connect('/run/cut')
        body = json.dumps(config(2)).encode()
        ctl.sendall(f'APPLY 1 {len(body)}\n'.encode() + body)
        deadline = time.monotonic() + 10
        while not Path('/run/stopped').exists():
            assert time.monotonic() < deadline and proc.poll() is None
            time.sleep(.005)
        assert len(owned()) == len(guards()) == 2
        ctl.setblocking(False)
        try:
            ctl.recv(1)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('unexpected reply or EOF before power cut')
        print('WG-CUT', phase, flush=True)
        time.sleep(120)


def recover(phase):
    prior, table = json.loads(Path('/disk/prior').read_text())
    run('ip', 'link', 'add', prior, 'type', 'veth', 'peer', 'name', 'foreign')
    run('nft', 'add', *table.split())
    index = 1 if phase == 'before' else 2
    raw = CONFIG.read_bytes()
    assert json.loads(raw) == {'revision': index, 'format': 'steer-spec-v3', 'document': config(index)}
    records = {p: p.read_bytes() for p in JOURNAL.glob('r-*')}
    assert len(records) == 10
    for value in (key(1), key(64)):
        assert value.encode() not in raw and all(value.encode() not in data for data in records.values())
    def reject(name, restore=True):
        with start(name, restore) as proc:
            assert proc.wait(timeout=8) != 0 and not proc.stdout.read()
        assert owned() == {prior} and guards() == {table}
    reject('strict', False)
    CONFIG.write_bytes(raw.replace(b'"direct"', b'"block"'))
    reject('digest')
    CONFIG.write_bytes(raw)
    record = sorted(records)[-1]
    record.write_bytes(records[record][:-1])
    reject('damaged')
    record.write_bytes(records[record])
    assert records == {p: p.read_bytes() for p in JOURNAL.glob('r-*')}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
        busy.bind(('0.0.0.0', 30000 + index))
        reject('occupied')
        assert CONFIG.read_bytes() == raw
    with start('boot') as proc:
        state = json.loads(line(proc).removeprefix('READY '))
        assert state['revision'] == 4 and state['runtimeReady']
        assert control('/run/boot', 'GET')[1]['document'] == config(index)
        assert control('/run/boot', 'APPLY', config(2), index)[0] == 409
        assert json.loads(CONFIG.read_bytes())['revision'] == 4
        assert len(owned()) == len(guards()) == 2 and prior in owned() and table in guards()
        assert len(list(JOURNAL.glob('r-*-00000007-3'))) == 3
        proc.terminate()
        assert proc.wait(timeout=5) == 0
    with start('again') as proc, child('unshare', '-n', 'sh', '-c', 'echo READY; exec sleep 60') as peer:
        assert json.loads(line(proc).removeprefix('READY '))['revision'] == 4
        assert line(peer) == 'READY'
        ns = ('nsenter', '-t', str(peer.pid), '-n')
        run('ip', 'link', 'add', 'outer', 'type', 'veth', 'peer', 'name', 'inner')
        run('ip', 'link', 'set', 'inner', 'netns', str(peer.pid))
        run('ip', 'addr', 'add', '192.0.2.1/24', 'dev', 'outer')
        run('ip', 'link', 'set', 'outer', 'up')
        run(*ns, 'ip', 'addr', 'add', '192.0.2.2/24', 'dev', 'inner')
        run(*ns, 'ip', 'link', 'set', 'inner', 'up')
        run(*ns, 'ip', 'link', 'add', 'wg-peer', 'type', DEVICE)
        private, psk = Path('/run/private'), Path('/run/psk')
        private.write_text(key(32))
        psk.write_text(key(64))
        other = (ns, psk, '192.0.2.1')
        prefix = f'10.20{index}.0'
        peer_config(other, 2, run('wg', 'pubkey', input=key(1)).strip(), 30000 + index, prefix, private)
        traffic([other], prefix, foreign=(prior,))
        proc.terminate()
        assert proc.wait(timeout=5) == 0
    print('WG-PASS', phase, flush=True)


if __name__ == '__main__':
    assert __debug__ and Path('/.power-test').exists()
    assert not os.path.samefile('/proc/self/ns/net', '/proc/self/fd/3')
    os.umask(0o077)
    mode, phase = sys.argv[1:]
    {'cut': cut, 'recover': recover}[mode](phase)
