"""Lifecycle of the pinned 2.7 gateway in a dedicated Linux router."""
from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import time

from lan_profile import decode, engine_env, require


def private_router():
    require(not os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net') and
            not os.path.samefile('/proc/self/ns/mnt', '/proc/1/ns/mnt') and
            not os.path.samefile('/etc/iproute2', '/proc/1/root/etc/iproute2'),
            'gateway needs a dedicated network namespace and private iproute2 directory')


@contextmanager
def running(code, state, root, guard):
    exe = code / 'legacy-gateway-v2'
    inventory = decode((state/'inventory.json').read_bytes())
    # Complex retained profiles require separate device and plugin provisioning.
    require(inventory.get('profile') != 'retain', 'retained gateway is externally managed')
    source = state / 'legacy'
    spec = source / inventory.get('source', 'spec.json')
    runtime, empty, lists = root/'lan', root/'empty', root/'lists'
    for folder in (runtime, empty, lists):
        folder.mkdir(mode=0o700)
    env = engine_env(empty)
    ctl = root/'lan.sock'

    def command(*args):
        return subprocess.check_output(args, cwd=source, env=env, timeout=8)

    def applied():
        return b'table inet steer\n' in command('nft', 'list', 'tables')

    require(not applied() and Path('/sys/class/net/br-lan').exists(), 'gateway unavailable or busy')
    argv = [exe, 'daemon', '--apply', '--state-dir', runtime, '--spec', spec,
            '--socket', ctl, '--lists-dir', lists]
    with subprocess.Popen(argv, cwd=source, env=env, preexec_fn=guard, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL) as gateway:
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline:
                require(gateway.poll() is None, 'gateway exited during startup')
                if ctl.is_socket() and applied():
                    info = decode(command(exe, 'ctl', '--socket', ctl, 'version'))
                    require(info.get('spec_path') == str(spec) and info.get('state_dir') == str(runtime),
                            'unexpected gateway configuration')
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
            command(exe, 'down', '--state-dir', runtime)
            require(not applied() and status == 0, 'gateway shutdown incomplete')
