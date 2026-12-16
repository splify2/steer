"""Cut a NIC-less QEMU guest during and after stopped Linux bundle transitions."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

import linux_test_guest
import pair_guest  # include the Python guest's extension modules in initramfs

HERE = Path(__file__).parent.resolve()


def modules(root, kernel):
    release = kernel.resolve().name.removeprefix('vmlinuz-')
    paths = {}
    for driver in ('veth','nft_ct','nft_chain_nat','nft_nat','nft_masq','nft_redir',
                   'nft_reject_inet','nft_fib_inet','nft_limit','nft_socket','nft_tproxy'):
        lines = subprocess.check_output(['modprobe','--show-depends','-S',release,driver],text=True)
        for line in lines.splitlines():
            if line.startswith('insmod '):
                paths[Path(line.split()[1])] = None
    files = {}
    for idx, path in enumerate(paths):
        name = f'module{idx}.ko'
        if path.suffix == '.zst':
            subprocess.run(['zstd','-qd',path,'-o',root/name],check=True)
            path = root/name
        files[name] = path
    return files


def main(kernel, baseline, binary, host, assets):
    with tempfile.TemporaryDirectory(prefix='steer-pair-') as td:
        root = Path(td)
        files = modules(root,kernel)
        init = ''.join(f'insmod /{m} || echo GUEST-FAIL\n' for m in files)
        init += '''export PATH=/usr/bin:/bin
mkdir -p /etc/iproute2 /var/run
touch /.pair-vm
mount -t ext4 /dev/vda /disk
chmod 700 /disk
for token in $(cat /proc/cmdline); do case "$token" in phase=*) phase=${token#phase=} ;; esac; done
/usr/bin/python3 -BSu /pair_guest.py "$phase" || echo GUEST-FAIL
'''
        archive = baseline/'rollback.tar'
        meta = json.loads((baseline/'baseline.json').read_bytes())
        assert meta['commit']=='c635ca338fc07961d298f702c57d61bad4a58e23'
        assert hashlib.sha256(archive.read_bytes()).hexdigest()==meta['rollback']
        with tarfile.open(archive) as tf:
            (root/'gateway').write_bytes(tf.extractfile('core/steerd').read())
        tools = {'usr/bin/'+cmd:shutil.which(cmd) for cmd in ('ip','nft','nsenter')}
        tools.update({'gateway':root/'gateway','package/core':binary,'package/ui':host})
        package = {'core':binary,'ui':host}
        for path in assets.rglob('*'):
            if path.is_file():
                name = 'assets/'+path.relative_to(assets).as_posix()
                package[name] = path
                files['package/'+name] = path
        (root/'package.json').write_text(json.dumps({n:hashlib.sha256(p.read_bytes()).hexdigest()
                                                    for n,p in package.items()}))
        files['package.json'] = root/'package.json'
        for name in ('pair_guest','pair_v27','bundle','lan_profile'):
            files[name+'.py'] = HERE/(name+'.py')
        initrd = linux_test_guest.initramfs(root,init,('prototype_test','vless_loopback_test',
            'socks_loopback_test'),tools,files)
        disk = root/'scratch.ext4'
        with disk.open('wb') as out:
            out.truncate(128*1024*1024)
        subprocess.run(['mkfs.ext4','-q','-F',disk],check=True)
        boots = set()
        phases = ('install','upgrade-state','upgrade-ready','upgrade-link','upgrade',
                  'remove-link','remove','restore-link','restore','rollback-link','rollback','finish')
        for phase in phases:
            boot = linux_test_guest.boot(kernel,initrd,'PAIR-CUT '+phase,
                                         options='phase='+phase,disk=True)
            assert boot not in boots
            boots.add(boot)
        print(f'PASS {len(boots)} cold boots, six mid-operation cuts on private ext4, real v2.7 forwarding policy before/after and offline rollback')


if __name__ == '__main__':
    main(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
