#!/usr/bin/env python3
"""Replay both shipped keep.d inputs on synthetic trees. Never read a live router."""
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tarfile
import tempfile

KEEP = Path(__file__).resolve().parents[1]/'files/lib/upgrade/keep.d'


def inventory(root):
    return {p.relative_to(root).as_posix(): (hashlib.sha256(p.read_bytes()).hexdigest(),
            p.stat().st_uid,p.stat().st_gid,stat.S_IMODE(p.stat().st_mode))
            for p in root.rglob('*') if p.is_file()}


def exercise(work, engine, source, kind):
    old, new = work/'old', work/'new'
    spec = f'etc/steer/spec.{kind}'
    doc = b'{"version":2,"outputs":{"stop":{"kind":"block"}},"rules":[{"name":"deny","to":"all","out":"stop"}]}'
    if kind=='yaml':
        doc = b'version: 2\noutputs:\n  stop: {kind: block}\nrules:\n  - {name: deny, to: all, out: stop}\n'
    values = {spec:doc,'etc/steer/select':b'group primary\n','etc/steer/sub.txt':b'fixture\n',
              'etc/steer/sub.userinfo':b'upload=10; download=20\n',
              'etc/steer/subs/edge/sub.txt':b'second subscription\n',
              'etc/steer/lists/custom/nested/user.lst':b'example.test\n',
              'etc/steer/awg/profile.conf':b'private fixture\n',
              'etc/steer/xsteer/peer':b'peer fixture\n','etc/steer/warp/state.json':b'{}',
              'etc/steer/plugins/state.json':b'{"schema":1,"plugins":{}}',
              'usr/lib/steer/plugins/proxy/plugin.json':source['shared/plugins/proxy/plugin.json'],
              'usr/lib/steer/plugins/proxy/bin/proxy':source['shared/plugins/proxy/bin/proxy'],
              'usr/lib/steer/plugins/net1/lib/libs2p-net.so.1':source['shared/libs2p-net.so.1']}
    temporary = {'etc/steer/lists/catalog/download.lst':b'refresh','tmp/steer/session':b'ephemeral',
                 'usr/bin/steerd':b'firmware-owned','etc/steer/admin-session':b'local-only'}
    for rel,data in {**values,**temporary}.items():
        path = old/rel
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
        path.chmod(0o500 if '/bin/' in rel else 0o600)
    before = inventory(old)
    paths = []
    for group in ('steer','steer-plugins'):
        for line in (KEEP/group).read_text().splitlines():
            assert line.startswith(('/etc/steer/', '/usr/lib/steer/')) and '..' not in line
            rel = line.strip('/')
            if (old/rel).exists():
                paths.append(rel)
    archive = work/'kept.tar.gz'
    subprocess.run(['tar','-C',old,'-czf',archive,'--',*paths],check=True)
    with tarfile.open(archive) as tf:
        names = [entry.name for entry in tf if entry.isfile()]
        assert len(names)==len(values) and set(names)==values.keys()
    new.mkdir()
    subprocess.run(['tar','-C',new,'-xzpf',archive],check=True)
    assert inventory(new)=={k:before[k] for k in values} and inventory(old)==before
    def effective(tree):
        env={'STEER_PLUGIN_DIR':str(tree/'usr/lib/steer/plugins'),
             'STEER_PLUGIN_ETC':str(tree/'etc/steer/plugins'),'STEER_PLUGIN_AUTO':'0','PATH':''}
        return subprocess.check_output([engine,'spec','convert','--json','--spec',tree/spec],
                                       env=env,cwd=work,timeout=10)
    assert effective(old)==effective(new)
    assert json.loads(effective(new))['rules'][0]['out']=='stop'
    assert not (new/'etc/steer'/('spec.yaml' if kind=='json' else 'spec.json')).exists()
    print('PASS host keep.d round trip',kind,len(values),'files, modes, owners, plugin/runtime, spec conversion, exclusions')


if __name__=='__main__':
    os.umask(0o077)
    baseline = Path(sys.argv[1]).resolve()
    meta = json.loads((baseline/'baseline.json').read_bytes())
    archive = baseline/'rollback.tar'
    assert meta['commit']=='c635ca338fc07961d298f702c57d61bad4a58e23'
    assert hashlib.sha256(archive.read_bytes()).hexdigest()==meta['rollback']
    with tempfile.TemporaryDirectory() as td, tarfile.open(archive) as tf:
        engine = Path(td)/'steerd'
        engine.write_bytes(tf.extractfile('core/steerd').read())
        engine.chmod(0o500)
        inputs = {n:tf.extractfile(n).read() for n in ('shared/plugins/proxy/plugin.json',
                  'shared/plugins/proxy/bin/proxy','shared/libs2p-net.so.1')}
        for mode in ('json','yaml'):
            exercise(Path(td)/mode,engine,inputs,mode)
