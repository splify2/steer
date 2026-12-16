"""One LAN owner per dedicated Linux router. Use only checked generation inputs."""
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import subprocess
import time

from lan_profile import decode, engine_env, require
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
    for folder in (runtime, empty, lists):
        folder.mkdir(mode=0o700)
    env = engine_env(empty)
    ctl = root/'lan.sock'
    migrated = inventory.get('profile') == 'migrate'
    if migrated:
        exe, source = code/'core', root/'policy'
        pair_v27.stage_lan(exe, state, inventory, source)
        spec = source/'spec.json'
        argv = [exe, '--lan-serve', spec, runtime, ctl, lists, str(lock)]
        down = [exe, '--lan-down', runtime]
    else:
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

    require(not owns_tables() and Path('/sys/class/net/br-lan').exists(),
            'gateway unavailable or busy')
    original_rules = routing_rules() if migrated else None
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
                        yield gateway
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
                command(*down)
            require(not owns_tables(), 'gateway nft tables remain after shutdown')
            if migrated:
                require(routing_rules() == original_rules, 'gateway routing rules changed after shutdown')
            require(status == 0, f'gateway exited abnormally (status {status})')
