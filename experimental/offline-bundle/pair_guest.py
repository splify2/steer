"""Private initramfs fixture. Only the scratch ext4 survives cold guest stops."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import bundle
import pair_v27
import pair_service
import ctypes
import select
import socket
from lan_profile import engine_env, encode, sha
from prototype_test import core
from socks_loopback_test import connect, greeting, request, response

ROOT = Path('/disk')
PREFIX = ROOT/'prefix'
FIRST = ROOT/'first'
ORIGINAL = ROOT/'original'
READY = ROOT/'candidate'
PACKAGE = Path('/package')
RELEASE = Path('/package.json')
PORT = 17080
SPEC = {'version': 2, 'lan': {'devices': ['br-lan']},
        'outputs': {'allow': {'kind': 'direct'}, 'stop': {'kind': 'block'}},
        'rules': [{'name': 'deny', 'to': 'all', 'out': 'stop'},
                  {'name': 'bypass', 'to': 'all', 'out': 'allow', 'enabled': False}]}


def put(path, data):
    with path.open('xb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    bundle.syncdir(path.parent)


def setup():
    PREFIX.mkdir(mode=0o700)
    FIRST.mkdir()
    (FIRST/'state').mkdir()
    files = {'core': Path('/gateway').read_bytes(), 'state/FORMAT': ('steer-legacy-'+Path('/tag').read_text()+'\n').encode(),
             'state/spec.json': encode(SPEC)}
    for name, data in files.items():
        put(FIRST/name, data)
    put(ORIGINAL, encode({name:sha(data) for name,data in files.items()}))
    with bundle.locked(PREFIX):
        bundle.install(PREFIX, FIRST, ORIGINAL)
        before = bundle.active(PREFIX)
        put(ROOT/'before', before.encode())
        params = (PREFIX, before, ORIGINAL, PORT)
        digest = sha(encode(pair_v27.plan(*params)[0]))
        put(ROOT/'receipt', digest.encode())
        pair_v27.prepare(*params, PACKAGE, bundle.manifest(RELEASE), READY, digest)


def run(*args):
    subprocess.run(args, check=True, timeout=12)


def router(isolate):
    # All interfaces and processes belong to the throw-away guest.
    if isolate:
        assert Path('/.pair-vm').exists() and ROOT.is_mount()
        # Model NetworkNamespacePath and the private iproute2 mount in the unit.
        assert ctypes.CDLL(None).unshare(0x40000000 | 0x00020000) == 0
        run('mount', '-t', 'sysfs', 'sys', '/sys')
        run('mount', '-t', 'tmpfs', 'tmpfs', '/etc/iproute2')
        run('ip', 'link', 'set', 'lo', 'up')
    for name, device, segment in [('client','br-lan','192.0.2'), ('sink','wan0','198.51.100')]:
        run('ip','netns','add',name)
        run('ip','link','add',device,'type','veth','peer','name','eth0','netns',name)
        run('ip','addr','add',segment+'.1/24','dev',device)
        run('ip','link','set',device,'up')
        run('ip','-n',name,'addr','add',segment+'.2/24','dev','eth0')
        run('ip','-n',name,'link','set','eth0','up')
        run('ip','-n',name,'route','add','default','via',segment+'.1')
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1')


def lan(binary, spec):
    router(binary.name == 'legacy-gateway-v2')
    listener = """import socket
s=socket.socket()
s.bind(('198.51.100.2',17888))
s.listen()
print('ready',flush=True)
while True:
    c,_=s.accept()
    c.sendall(b'alive')
    c.close()
"""
    probe = """import socket
try:
    with socket.create_connection(('198.51.100.2',17888),timeout=2) as c:
        assert c.recv(5)==b'alive'
except OSError:
    raise SystemExit(42)
"""
    def exchange(allowed):
        code = subprocess.run(['ip','netns','exec','client',sys.executable,'-BS','-c',probe],timeout=9).returncode
        assert code == (0 if allowed else 42), (code,allowed)
    with subprocess.Popen(['ip','netns','exec','sink',sys.executable,'-BS','-c',listener],
                          stdout=subprocess.PIPE) as sink:
        try:
            assert sink.stdout.readline() == b'ready\n'
            exchange(True)
            if binary.name == 'legacy-gateway-v2':
                auth = Path('/run/admin')
                auth.write_text(os.urandom(32).hex())
                command = [sys.executable, '-BS', '/pair_service.py', '--gateway',
                           '--prefix', PREFIX, '--manifest', ORIGINAL, '--package-manifest', RELEASE,
                           '--generation', (ROOT/'before').read_text(), '--candidate', bundle.active(PREFIX),
                           '--expected', (ROOT/'receipt').read_text(), '--port', str(PORT),
                           '--prepared', READY, '--admin-file', auth, '--public-key', '/public',
                           '--signature', '/signature']
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notifications:
                    address = '/run/notify'
                    notifications.bind(address)
                    notifications.settimeout(4)
                    with subprocess.Popen(command, stdout=subprocess.PIPE,
                                          env=dict(os.environ, NOTIFY_SOCKET=address)) as proc:
                        try:
                            assert select.select([proc.stdout], [], [], 25)[0]
                            info = json.loads(proc.stdout.readline())
                            assert notifications.recv(64) == b'READY=1'
                            assert info['revision'] == 1 and info['generation'] == bundle.active(PREFIX)
                            assert len({info[name] for name in ('core','ui','gateway')}) == 3
                            exchange(False)
                            with connect(PORT) as sock:
                                greeting(sock)
                                sock.sendall(request(17888))
                                assert response(sock) == 2
                        finally:
                            proc.terminate()
                            try:
                                rc = proc.wait(timeout=25)
                            except subprocess.TimeoutExpired:
                                proc.kill()
                                raise
                        assert rc == 0 and notifications.recv(64) == b'STOPPING=1'
                exchange(True)
                print('PASS signed service, joint gateway, Core, UI and shutdown')
                return
            state = Path('/run/engine')
            state.mkdir()
            env = engine_env('/tmp')
            subprocess.run([binary,'apply','--state-dir',state,'--spec',spec],env=env,check=True,timeout=12)
            exchange(False)
            subprocess.run([binary,'down','--state-dir',state],env=env,check=True,timeout=12)
            exchange(True)
        finally:
            sink.terminate()
            sink.wait(timeout=5)


def verify(paired):
    current = bundle.active(PREFIX)
    folder = PREFIX/current
    state = bundle.state_path(PREFIX,current)
    bundle.verify_offline(PREFIX,current,READY/'manifest.json' if paired else ORIGINAL)
    if paired:
        assert json.loads((state/'legacy/spec.json').read_bytes()) == SPEC
        doc = json.loads((state/'local.json').read_bytes())
        with core(str(folder/'core'),'/run',doc):
            with connect(PORT) as sock:
                greeting(sock)
                sock.sendall(request(17888))
                assert response(sock) == 2
        lan(folder/'legacy-gateway-v2', state/'legacy/spec.json')
    else:
        assert json.loads((state/'spec.json').read_bytes()) == SPEC
        lan(folder/'core', state/'spec.json')


def cut(phase):
    print('PAIR-CUT',phase,flush=True)
    time.sleep(120)
    raise RuntimeError('guest was not stopped')


def interrupt(phase, before):
    # Guest-only failpoints. Leave the installer suspended with its lock held.
    original = bundle.syncdir

    def sync(path):
        path = Path(path)
        if phase.endswith('-link') and path == PREFIX and bundle.active(PREFIX) != before:
            cut(phase)  # rename/unlink has returned, directory fsync has not run
        original(path)
        if ((phase == 'upgrade-state' and path == PREFIX/'states') or
                (phase == 'upgrade-ready' and path == PREFIX/'generations')):
            assert bundle.active(PREFIX) == before
            cut(phase)

    bundle.syncdir = sync


def check_pair(target, first, manifest):
    # The service journal is separate. Every seed byte must still match.
    bundle.verify_offline(PREFIX,target,manifest)
    assert bundle.read_file(PREFIX/target,'.previous') == first.encode()
    state = bundle.state_path(PREFIX,target)
    for name,digest in bundle.manifest(manifest).items():
        if name.startswith('state/'):
            assert sha(bundle.read_file(state,name[6:])) == digest


def transition(phase):
    first = (ROOT/'before').read_text()
    expected = (ROOT/'receipt').read_text()
    manifest = READY/'manifest.json'
    current = bundle.active(PREFIX)
    bundle.verify_offline(PREFIX,first,ORIGINAL)
    assert bundle.read_file(bundle.state_path(PREFIX,first),'spec.json') == encode(SPEC)
    if phase == 'finish':
        assert current == first
        verify(False)
        return
    action, _, window = phase.partition('-')
    if phase in ('remove-link', 'rollback-link'):
        # The real service takes the generation lock itself.
        verify(True)
    if window:
        interrupt(phase,current)
    else:
        print('PAIR-RECOVERY',action,current or 'removed',flush=True)
    # Before directory fsync either complete selection is legal. Retry only
    # when the pre-operation selection survived, then recheck the result.
    with bundle.locked(PREFIX):
        if action == 'upgrade':
            if window:
                assert current == first
                pair_v27.activate(PREFIX,first,ORIGINAL,PORT,bundle.manifest(RELEASE),READY,expected)
            else:
                selected = pair_v27.resume_activate(PREFIX,first,ORIGINAL,PORT,
                                                    bundle.manifest(RELEASE),READY,expected)
                assert selected == bundle.active(PREFIX)
            check_pair(bundle.active(PREFIX),first,manifest)
        else:
            if phase == 'remove-link':
                put(ROOT/'after',current.encode())
            after = (ROOT/'after').read_text()
            check_pair(after,first,manifest)
            if action == 'remove':
                assert current in (after,None)
                if current:
                    bundle.remove(PREFIX,after,manifest)
                assert bundle.active(PREFIX) is None
            elif action == 'restore':
                assert current in (after,None)
                if not current:
                    bundle.restore(PREFIX,after,manifest)
                assert bundle.active(PREFIX) == after
            elif action == 'rollback':
                assert current in (after,first)
                if current == after:
                    pair_v27.rollback(PREFIX,first,ORIGINAL,after,manifest)
                assert bundle.active(PREFIX) == first
            else:
                raise ValueError(phase)
        assert not window, 'missed required power cut'
        bundle.syncdir(PREFIX)


def main(phase):
    assert Path('/.pair-vm').exists() and ROOT.is_mount() and Path('/dev/vda').is_block_device()
    os.umask(0o077)
    if phase == 'policy':
        import pair_policy_guest
        pair_policy_guest.exercise()
    elif phase == 'install':
        setup()
        verify(False)
    else:
        transition(phase)
    cut(phase)


if __name__ == '__main__':
    main(sys.argv[1])
