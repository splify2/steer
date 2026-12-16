#!/usr/bin/env python3
"""Exercise the real local API, journal, kernel WireGuard and nft in a temporary guest."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import linux_test_guest
import wg_power_guest  # collect guest stdlib dependencies


def guest_modules(root, kernel):
    release = kernel.resolve().name.removeprefix('vmlinuz-')
    paths = {}
    for driver in ('veth', 'wireguard', 'nft_ct'):
        output = subprocess.check_output(['modprobe', '--show-depends', '-S', release, driver], text=True)
        for line in output.splitlines():
            if line.startswith('insmod '):
                paths[Path(line.split()[1])] = None
    files = {}
    for i, path in enumerate(paths):
        name = f'module{i}.ko'
        if path.suffix == '.zst':
            subprocess.run(['zstd', '-qd', path, '-o', root / name], check=True)
            path = root / name
        files[name] = path
    return files


def main(kernel, core, default, fault, *awg):
    with tempfile.TemporaryDirectory(prefix='steer-wg-guest-') as td:
        root = Path(td)
        files = guest_modules(root, kernel)
        if awg:
            module, tool = awg
            files['amneziawg.ko'] = module
        script = ''.join(f'insmod /{name} || echo GUEST-FAIL\n' for name in files)
        if awg:
            script += 'export STEER_TEST_AWG=1\n'
        script += """export PATH=/usr/bin:/bin
if test -b /dev/vda; then
    touch /.power-test
    mount -t ext4 /dev/vda /disk
    unshare -n -- /usr/bin/python3 -B -S -u /wg_power_guest.py "$mode" "$phase" 3</proc/self/ns/net || echo GUEST-FAIL
elif unshare -n -- /usr/bin/python3 -B -S -u /prototype_wg_apply_test.py /core /default /fault.so 3</proc/self/ns/net; then
    echo WG-PASS
else
    echo GUEST-FAIL
fi
"""
        tools = {'usr/bin/' + name: shutil.which(name) for name in ('wg', 'nft', 'ip', 'ping', 'nsenter', 'unshare')}
        if awg:
            tools['usr/bin/awg'] = tool
        archive = linux_test_guest.initramfs(root, script,
            ('wg_power_guest', 'prototype_wg_apply_test', 'kernel_wg_owned_stage_test', 'prototype_test',
             'socks_loopback_test', 'vless_loopback_test'),
            {'core': core, 'default': default, 'fault.so': fault, **tools}, files)
        linux_test_guest.boot(kernel, archive, 'WG-PASS')
        for phase in ('before', 'after'):
            disk = root / 'scratch.ext4'
            with disk.open('wb') as out:
                out.truncate(64 * 1024 * 1024)
            subprocess.run(['mkfs.ext4', '-q', '-F', disk], check=True)
            a = linux_test_guest.boot(kernel, archive, 'WG-CUT ' + phase,
                                      options=f'mode=cut phase={phase}', disk=True)
            b = linux_test_guest.boot(kernel, archive, 'WG-PASS ' + phase,
                                      options=f'mode=recover phase={phase}', disk=True)
            if a == b:
                raise RuntimeError('same boot_id')
            print('PASS kernel WG ext4 recovery', phase, flush=True)


if __name__ == '__main__':
    main(*map(Path, sys.argv[1:]))
