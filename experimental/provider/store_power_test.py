#!/usr/bin/env python3
"""Boot only a temporary initramfs and one scratch ext4 file. No KVM or network."""
import argparse
import os
from pathlib import Path
import selectors
import shutil
import subprocess
import sys
import sysconfig
import tempfile
import time

# Import the same Python modules here to collect their stdlib dependencies.
import store_power_guest

INIT = """#!/bin/busybox sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
ip link set lo up
mount -t ext4 /dev/vda /disk
chmod 700 /run
mode=
phase=
for token in $(cat /proc/cmdline); do
    case "$token" in
      mode=*) mode=${token#mode=} ;;
      phase=*) phase=${token#phase=} ;;
    esac
done
echo GUEST-BOOT $(cat /proc/sys/kernel/random/boot_id)
if ! /usr/bin/python3 -B -S -u /store_power_guest.py "$mode" "$phase"; then
    echo STORE-FAIL
fi
sleep 90
"""


def initramfs(root, args):
    fs = root / 'fs'
    for name in ('dev', 'disk', 'proc', 'sys', 'bin', 'tmp', 'run'):
        (fs / name).mkdir(parents=True)
    (fs / 'init').write_text(INIT)
    (fs / 'init').chmod(0o755)
    (fs / '.power-test').touch()
    shutil.copyfile(shutil.which('busybox'), fs / 'bin/busybox')
    (fs / 'bin/busybox').chmod(0o755)
    here = Path(store_power_guest.__file__).parent
    for name in ('store_power_guest', 'prototype_test', 'socks_loopback_test', 'vless_loopback_test'):
        shutil.copy(here / (name + '.py'), fs)
    elf = {Path('/usr/bin/python3'): sys.executable, Path('/steer-prototype'): args.core,
           Path('/store-fault.so'): args.shim}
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


def boot(kernel, archive, mode, phase):
    command = ['qemu-system-x86_64', '-machine', 'pc,accel=tcg', '-cpu', 'max', '-m', '512',
               '-nodefaults', '-display', 'none', '-monitor', 'none', '-serial', 'stdio',
               '-no-reboot', '-nic', 'none', '-kernel', str(kernel.resolve()), '-initrd', archive.name,
               '-drive', 'file=scratch.ext4,format=raw,if=virtio,cache=none',
               '-append', f'console=ttyS0 quiet panic=-1 mode={mode} phase={phase}']
    marker = ('STORE-CUT ' if mode == 'cut' else 'STORE-PASS ') + phase
    boot_id = None
    with subprocess.Popen(command, cwd=archive.parent, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(proc.stdout, selectors.EVENT_READ)
                deadline = time.monotonic() + 90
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
                        if line == 'STORE-FAIL':
                            raise RuntimeError(f'guest failure: {phase}/{mode}')
                        if boot_id and (line == marker or line in (marker + ' 1', marker + ' 2')):
                            return boot_id
            raise RuntimeError(f'guest failed to reach {marker}')
        finally:
            proc.kill()
            proc.wait(timeout=10)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=Path)
    parser.add_argument('shim', type=Path)
    parser.add_argument('--kernel', default=Path('/boot/vmlinuz'), type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='steer-store-') as td:
        root = Path(td)
        archive = initramfs(root, args)
        disk = root / 'scratch.ext4'
        for phase in ('written', 'prepared', 'renamed', 'synced'):
            with disk.open('wb') as out:
                out.truncate(64 * 1024 * 1024)
            subprocess.run(['mkfs.ext4', '-q', '-F', disk], check=True)
            before = boot(args.kernel, archive, 'cut', phase)
            after = boot(args.kernel, archive, 'recover', phase)
            if before == after:
                raise RuntimeError('same boot_id')
            print('PASS cold ext4 recovery', phase, flush=True)


if __name__ == '__main__':
    main()
