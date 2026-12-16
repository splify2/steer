"""Temporary Linux x86_64 test guests, using TCG with no network adapter."""
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import sysconfig
import time

INIT = """#!/bin/busybox sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
ip link set lo up
chmod 700 /run
echo GUEST-BOOT $(cat /proc/sys/kernel/random/boot_id)
"""


def initramfs(root, script, modules, binaries, static=None):
    fs = root / 'fs'
    for name in ('dev', 'disk', 'proc', 'sys', 'bin', 'tmp', 'run'):
        (fs / name).mkdir(parents=True)
    (fs / 'init').write_text(INIT + script + '\nsleep 90\n')
    (fs / 'init').chmod(0o755)
    shutil.copyfile(shutil.which('busybox'), fs / 'bin/busybox')
    (fs / 'bin/busybox').chmod(0o755)
    here = Path(__file__).parent
    for name in modules:
        shutil.copy(here / (name + '.py'), fs)
    for name, source in (static or {}).items():
        (fs / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, fs / name)
    elf = {Path('/usr/bin/python3'): sys.executable}
    for name, source in binaries.items():
        elf[Path('/') / name] = source
    stdlib = Path(sysconfig.get_path('stdlib')).resolve()
    dest = fs / stdlib.relative_to('/')
    # Only stdlib source and the shared objects needed by the fixture.
    shutil.copytree(stdlib, dest, ignore=shutil.ignore_patterns(
        '__pycache__', 'lib-dynload', 'site-packages', 'dist-packages', 'test', 'tests', 'config-*'))
    for module in list(sys.modules.values()):
        path = Path(getattr(module, '__file__', None) or '.').resolve()
        if path.is_relative_to(stdlib) and path.suffix == '.so':
            elf[path] = path
    libs = set()
    for path, source in elf.items():
        dest = fs / path.relative_to('/')
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(source, dest)
        for line in subprocess.check_output(['ldd', source], text=True).splitlines():
            for word in line.split():
                if word.startswith('/'):
                    libs.add(Path(word))
    for path in libs:
        dest = fs / path.relative_to('/')
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(path, dest)
    archive = root / 'guest.cpio'
    names = sorted(str(path.relative_to(fs)) for path in fs.rglob('*'))
    with archive.open('wb') as out:
        subprocess.run(['cpio', '--null', '--quiet', '-o', '-H', 'newc', '--owner=0:0'],
                       cwd=fs, input=('\0'.join(names) + '\0').encode(), stdout=out, check=True)
    return archive


def boot(kernel, archive, marker, *, options="", disk=False, timeout=90):
    command = ['qemu-system-x86_64', '-machine', 'pc,accel=tcg', '-cpu', 'max', '-m', '512',
               '-nodefaults', '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
               '-no-reboot', '-nic', 'none', '-kernel', str(kernel.resolve()), '-initrd', archive.name,
               '-append', f'console=ttyS0 quiet panic=-1 {options}']
    if disk:
        command.extend(['-drive', 'file=scratch.ext4,format=raw,if=virtio,cache=none'])
    boot_id = None
    with subprocess.Popen(command, cwd=archive.parent, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + timeout
                pending = b''
                while time.monotonic() < deadline and selector.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    pending += chunk
                    while b'\n' in pending:
                        raw, pending = pending.split(b'\n', 1)
                        line = raw.decode(errors='replace').strip()
                        print(line, flush=True)
                        if line.startswith('GUEST-BOOT '):
                            boot_id = line.split()[1]
                        if line == 'GUEST-FAIL':
                            raise RuntimeError(f'guest failed before {marker}')
                        if boot_id and line == marker:
                            return boot_id
            raise RuntimeError(f'guest failed to reach {marker}')
        finally:
            proc.kill()
            proc.wait(timeout=10)
