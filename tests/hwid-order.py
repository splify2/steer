"""Run: python3 tests/hwid-order.py build/steer [old/steer] (no host identifiers)."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve(strict=True)
baseline = Path(sys.argv[2]).resolve(strict=True) if len(sys.argv) > 2 else None
physical = dict(eth10='10:00:00:00:00:10', eth2='10:00:00:00:00:02',
                lan0='10:00:00:00:00:aa', wan0='10:00:00:00:00:bb',
                eno1='10:00:00:00:00:cc')
virtual = [f'veth{i:03d}' for i in range(70)]
# These names allow a better port after the cutoff on both name-sorted and
# insertion-ordered filesystems (including tmpfs's reverse creation order).
large = [f'eth{i:03d}' for i in reversed(range(80))] + [f'eno{i:03d}' for i in range(80)]
preferred_mac = physical['eth10']
other_mac = physical['lan0']


def ids(mac):
    if mac is None:
        return '', ''
    mac = mac.encode()
    return ('splify2-' + hashlib.sha256(b'splify2:' + mac).hexdigest()[:20],
            'sp-' + hashlib.pbkdf2_hmac('sha256', b'splify2-telemetry:' + mac,
                                        b'splify2-telemetry-id/1', 600000, 16).hex())


def priority(name):
    groups = ('eth', 'lan', 'wan')
    return next((i for i, prefix in enumerate(groups) if name.startswith(prefix)), len(groups)), name


def pair(order):
    early = max(order[:64], key=priority)
    late = min(order[64:], key=priority)
    assert priority(late) < priority(early), 'fixture needs a better port after entry 64'
    return early, late


def small_ports(order):
    return {name: physical[name] for name in order if name in physical}


def case(label, names, select, expected=None):
    with tempfile.TemporaryDirectory(prefix='hwid-order-') as tmp:
        net = Path(tmp) / 'net'
        net.mkdir()
        for name in names:
            (net / name).mkdir()
        # Observe readdir before populating ports. Writes inside them do not
        # change which names the old implementation sees first.
        order = os.listdir(net)
        macs = select(order)
        for name in names:
            port = net / name
            (port / 'address').write_text(macs.get(name, '10:00:00:00:00:ff') + '\n')
            if name in macs:
                (port / 'device').touch()

        def winner(entries):
            return min((n for n in entries if n in macs), key=priority, default=None)

        old, best = winner(order[:64]), winner(order)
        old_mac, new_mac = macs.get(old), macs.get(best)
        if expected is not None:
            assert (old_mac, new_mac) == expected, 'fixture order'
        env = dict(PATH=os.defpath, STEER_SYSNET=str(net), STEER_SYSINFO_MODEL=tmp+'/model',
                   STEER_OPENWRT_RELEASE=tmp+'/release', STEER_SOCKET=tmp+'/no.sock')

        def read_ids(cli):
            return tuple(json.loads(subprocess.check_output([cli, cmd], env=env))[key]
                         for cmd, key in [('sub-hwid', 'hwid'), ('dev-id', 'tid')])

        actual = read_ids(binary)
        before = read_ids(baseline) if baseline else None
        print(f'{label} ({len(order)}): first64={old} expected={best} '
              f'hwid={actual[0]!r} tid={actual[1]!r}'
              + (f' before: hwid={before[0]!r} tid={before[1]!r}' if before is not None else ''))
        assert actual == ids(new_mac), (label, 'new', actual)
        if before is not None:
            assert before == ids(old_mac), (label, 'old', before)


base_ports = ['eth10', 'eth2', 'lan0', 'wan0', 'eno1']
case('preferred first', large, lambda order: {order[0]: preferred_mac},
     (preferred_mac, preferred_mac))
case('other first', large, lambda order: dict(zip(pair(order), (other_mac, preferred_mac))),
     (other_mac, preferred_mac))
case('same MAC on a better port', large, lambda order: dict.fromkeys(pair(order), preferred_mac),
     (preferred_mac, preferred_mac))
case('physical late', large, lambda order: {order[-1]: preferred_mac}, (None, preferred_mac))
case('many eligible', large,
     lambda order: {name: f'10:00:00:00:01:{i:02x}' for i, name in enumerate(sorted(order))})
case('64 names', [*virtual[:59], *reversed(base_ports)], small_ports, (preferred_mac, preferred_mac))
case('lan before wan and other', ['eno1', 'wan0', 'lan0'], small_ports, (other_mac, other_mac))
case('wan before other', ['eno1', 'wan0'], small_ports, (physical['wan0'], physical['wan0']))
case('other physical', ['eno1'], small_ports, (physical['eno1'], physical['eno1']))
case('all virtual', virtual, small_ports, (None, None))
