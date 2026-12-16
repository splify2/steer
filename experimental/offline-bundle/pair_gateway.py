"""One LAN owner per dedicated Linux router. Use only checked generation inputs."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import shutil
import tempfile
import pair_rules
import bundle
import subprocess
import time

from lan_profile import decode, encode, engine_env, require, sha
import pair_v27


def private_router():
    require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net') and
            not os.path.samefile('/proc/self/ns/mnt', '/proc/1/ns/mnt') and
            not os.path.samefile('/etc/iproute2', '/proc/1/root/etc/iproute2'),
            'gateway needs a dedicated network namespace and private iproute2 directory')


def version(ctl):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(4)
        sock.connect(str(ctl))
        sock.sendall(b'version\n')
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile('rb') as reply:
            return decode(reply.readline(8192))


@contextmanager
def running(code, state, root, guard, inventory, lock):
    require(inventory.get('profile') != 'retain', 'retained gateway is externally managed')
    runtime, empty, lists = root/'lan', root/'empty', root/'lists'
    migrated = inventory.get('profile') == 'migrate'
    if migrated:
        runtime = state/'lan-run'
    for folder in (empty, lists):
        folder.mkdir(mode=0o700)
    env = engine_env(empty)
    ctl = root/'lan.sock'
    if migrated:
        env = pair_v27.lan_env(empty, code, inventory)
        exe, source = code/'core', root/'policy'
        pair_v27.stage_lan(exe, state, inventory, source)
        editor = pair_rules.Rules(state, root, inventory)
        spec = source/'spec.json'
        if editor.revision > 1:
            pair_v27.dry_run(exe, source, spec, env)
        argv = [exe, '--lan-serve', spec, runtime, ctl, lists, str(lock)]
        down = [exe, '--lan-down', runtime]
    else:
        runtime.mkdir(mode=0o700)
        exe, source = code/'legacy-gateway-v2', state/'legacy'
        spec = source/inventory.get('source', 'spec.json')
        argv = [exe, 'daemon', '--apply', '--state-dir', runtime, '--spec', spec,
                '--socket', ctl, '--lists-dir', lists]
        down = [exe, 'down', '--state-dir', runtime]

    def command(*args):
        return subprocess.check_output(args, cwd=source, env=env, timeout=8)

    def applied():
        return b'table inet steer\n' in command('nft', 'list', 'tables')

    def routing_rules():
        return tuple(command('ip', family, 'rule', 'show') for family in ('-4', '-6'))

    reserved = {b'table inet steer', b'table ip steer', b'table ip6 steer', b'table inet steer_obfs'}
    def owns_tables():
        return bool(reserved.intersection(command('nft', 'list', 'tables').splitlines()))

    require(Path('/sys/class/net/br-lan').exists(), 'gateway unavailable')
    if migrated:
        # Exclusive generation lock, independent verified seed, dedicated netns.
        # Never pass a registry found in a crash directory to down unchecked.
        lease = state/'lan-owner.json'
        boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        net = os.readlink('/proc/self/ns/net')
        with tempfile.TemporaryDirectory() as tmp:
            registry = command(exe, '--lan-registry', spec, tmp)
        if os.path.lexists(lease):
            previous = decode(pair_v27.private_copy(state, lease.name, 65536)[0])
            require(previous['seed'] == inventory['lan'] and previous['registry'] == sha(registry),
                    'stale LAN ownership')
            if previous['boot'] == boot:
                require(previous['net'] == net, 'LAN namespace changed during recovery')
                bundle.private_dir(runtime)
                require(bundle.read_file(runtime, 'registry') == registry, 'unexpected LAN registry')
                command(*down)
                require([line.decode() for line in routing_rules()] == previous['rules'],
                        'LAN recovery incomplete')
            lease.unlink()
            bundle.syncdir(state)
        if os.path.lexists(runtime):
            bundle.private_dir(runtime)
            shutil.rmtree(runtime)
        runtime.mkdir(mode=0o700)
        pair_rules.publish(runtime/'registry', registry)
        original_rules = routing_rules()
        require(not owns_tables() and not any(b'fwmark' in line for line in original_rules),
                'router namespace already owned')
        pair_rules.publish(lease, encode(dict(seed=inventory['lan'], boot=boot, net=net,
                           registry=sha(registry), rules=[r.decode() for r in original_rules])))
    else:
        require(not owns_tables(), 'gateway busy')
    with subprocess.Popen(argv, cwd=source, env=env, preexec_fn=guard, stdin=subprocess.DEVNULL,
                          pass_fds=(lock,) if migrated else (),
                          stdout=subprocess.DEVNULL) as gateway:
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                require(gateway.poll() is None, 'gateway exited during startup')
                if ctl.is_socket() and applied():
                    info = version(ctl)
                    require(info.get('spec_path') == str(spec) and info.get('state_dir') == str(runtime),
                            'unexpected gateway configuration')
                    if not migrated or info.get('lan_ready') is True:
                        yield gateway, (editor, exe, env) if migrated else None
                        return
                time.sleep(.05)
            raise ValueError('gateway readiness timeout')
        finally:
            gateway.terminate()
            try:
                status = gateway.wait(timeout=8)
            except subprocess.TimeoutExpired:
                gateway.kill()
                status = gateway.wait()
            if not migrated or status:
                if migrated:
                    require(bundle.read_file(runtime, 'registry') == registry, 'unexpected LAN registry')
                command(*down)
            require(not owns_tables(), 'gateway nft tables remain after shutdown')
            if migrated:
                require(routing_rules() == original_rules, 'gateway routing rules changed after shutdown')
                lease.unlink()
                bundle.syncdir(state)
                shutil.rmtree(runtime)
            require(status == 0, f'gateway exited abnormally (status {status})')
