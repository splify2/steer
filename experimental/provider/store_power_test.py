#!/usr/bin/env python3
"""Boot only a temporary initramfs and one scratch ext4 file. No KVM or network."""
import argparse
from pathlib import Path
import subprocess
import tempfile

import linux_test_guest
# Import the same Python modules here to collect their stdlib dependencies.
import store_power_guest

INIT = """touch /.power-test
mount -t ext4 /dev/vda /disk
mode=
phase=
for token in $(cat /proc/cmdline); do
    case "$token" in
      mode=*) mode=${token#mode=} ;;
      phase=*) phase=${token#phase=} ;;
    esac
done
if ! /usr/bin/python3 -B -S -u /store_power_guest.py "$mode" "$phase"; then
    echo GUEST-FAIL
fi
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('core', type=Path)
    parser.add_argument('shim', type=Path)
    parser.add_argument('--kernel', default=Path('/boot/vmlinuz'), type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='steer-store-') as td:
        root = Path(td)
        archive = linux_test_guest.initramfs(
            root, INIT, ('store_power_guest', 'prototype_test', 'socks_loopback_test', 'vless_loopback_test'),
            {'steer-prototype': args.core, 'store-fault.so': args.shim})
        disk = root / 'scratch.ext4'
        for phase in ('written', 'prepared', 'renamed', 'synced'):
            with disk.open('wb') as out:
                out.truncate(64 * 1024 * 1024)
            subprocess.run(['mkfs.ext4', '-q', '-F', disk], check=True)
            before = linux_test_guest.boot(args.kernel, archive, 'STORE-CUT ' + phase,
                                           options=f'mode=cut phase={phase}', disk=True)
            after = linux_test_guest.boot(args.kernel, archive, 'STORE-PASS ' + phase,
                                           options=f'mode=recover phase={phase}', disk=True)
            if before == after:
                raise RuntimeError('same boot_id')
            print('PASS cold ext4 recovery', phase, flush=True)


if __name__ == '__main__':
    main()
