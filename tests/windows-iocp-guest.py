"""Run the console IOCP test repeatedly in a NIC-less guest with a read-only Wine disk."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

INIT = r"""#!/bin/busybox sh
set -eu
export PATH=/bin
/bin/busybox --install -s /bin
trap 'echo IOCP-FAIL; poweroff -f' EXIT
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t ext4 -o ro,noload /dev/vda /tools
for dir in usr lib lib64; do ln -s "/tools/$dir" "/$dir"; done
mkdir -p /run/user/0 /dev/shm /etc /var /tmp/home
chmod 700 /run/user/0
echo 'root:x:0:0:root:/tmp/home:/bin/sh' >/etc/passwd
echo '127.0.0.1 localhost' >/etc/hosts
ip link set lo up
export HOME=/tmp/home WINEPREFIX=/tmp/profile WINEARCH=win64 WINEDEBUG=-all
export WINEDLLPATH=/usr/lib/x86_64-linux-gnu/wine
export WINEDLLOVERRIDES='wineboot.exe,mscoree,mshtml,explorer.exe,winemenubuilder.exe='
export LD_LIBRARY_PATH=/tools/usr/lib/x86_64-linux-gnu:/tools/lib/x86_64-linux-gnu
mkdir -p "$WINEPREFIX/drive_c/windows" "$WINEPREFIX/dosdevices"
ln -s ../drive_c "$WINEPREFIX/dosdevices/c:"
ln -s / "$WINEPREFIX/dosdevices/z:"
ln -s "$WINEDLLPATH/x86_64-windows" "$WINEPREFIX/drive_c/windows/system32"
for i in 1 2 3; do
    /usr/lib/wine/wine64 /test.exe >/tmp/out || { cat /tmp/out; exit 1; }
    cat /tmp/out
    test "$(grep -c '^PASS IOCP' /tmp/out)" = 3
    test "$(grep -c '^PASS service' /tmp/out)" = 1
    echo "IOCP-CYCLE $i"
done
trap - EXIT
poweroff -f
"""


def main(kernel, disk, executable):
    if not disk.is_file() or ',' in str(disk):
        raise ValueError('expected a local ext4 image of the Wine runtime')
    with tempfile.TemporaryDirectory(prefix='steer-iocp-') as name:
        root = Path(name)
        for folder in ('dev', 'proc', 'sys', 'bin', 'tools', 'tmp'):
            (root/folder).mkdir()
        (root/'init').write_text(INIT)
        (root/'init').chmod(0o755)
        shutil.copy(shutil.which('busybox'), root/'bin/busybox')
        shutil.copy(executable, root/'test.exe')
        paths = sorted(str(path.relative_to(root)) for path in root.rglob('*'))
        with (root/'init.cpio').open('wb') as out:
            subprocess.run(['cpio','--quiet','-o','-H','newc','--owner=0:0'], cwd=root,
                           input=('\n'.join(paths)+'\n').encode(), stdout=out, check=True)
        cmd = ['qemu-system-x86_64','-machine','pc,accel=tcg','-cpu','qemu64','-m','1536',
               '-nodefaults','-display','none','-monitor','none','-serial','stdio','-no-reboot',
               '-nic','none','-kernel',kernel,'-initrd','init.cpio','-append','console=ttyS0 quiet panic=-1',
               '-drive',f'file={disk},format=raw,if=virtio,readonly=on']
        result = subprocess.run(cmd, cwd=root, stdin=subprocess.DEVNULL, timeout=180,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        output = result.stdout.decode(errors='replace').replace('\r','')
        print(output)
        if result.returncode or 'IOCP-FAIL' in output or [
                line for line in output.splitlines() if line.startswith('IOCP-CYCLE')
                ] != ['IOCP-CYCLE 1', 'IOCP-CYCLE 2', 'IOCP-CYCLE 3']:
            raise SystemExit('Wine guest did not complete all IOCP checks')


if __name__ == '__main__':
    main(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
