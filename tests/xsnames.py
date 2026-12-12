"""Именованные профили, ограничения CA и перенос всех 256 нод в обе стороны."""
import base64
import os
from pathlib import Path
import subprocess
import sys
import tempfile

c, go = map(os.path.abspath, sys.argv[1:])


def run(*args, data='', fail=False):
    p = subprocess.run(args, input=data, text=True, capture_output=True, timeout=15)
    if bool(p.returncode) != fail:
        raise RuntimeError(f'{args[1]} код {p.returncode}, {p.stderr}')
    return p.stdout.strip()


def check(full):
    domain = '.'.join(['a'*61, 'b'*61, 'c'*61]) if full else 'example'

    def nodename(i):
        label = 'n' + str(i).zfill(62 if full else 1)
        return f'{label}.{domain}.xst'

    root = run(go, 'ca', 'init', 'ca.key', domain)
    issuer = run(go, 'ca', 'init', 'mid.key')
    mid = run(go, 'ca', 'intermediate', 'ca.key', issuer, '31', '48h')
    private = run(go, 'genkey')
    device = run(go, 'pubkey', data=private+'\n')
    chain = run(go, 'ca', 'device', 'mid.key', device, '31', '24h', mid)
    keys = [base64.b64encode(os.urandom(32)).decode() for _ in range(256)]
    name = nodename(255)
    if full:
        assert len(name) == 253
    run(go, 'ca', 'hub', 'mid.key', keys[-1], '31', '24h', mid, name)
    for wrong in ['a'*64+'.'+domain+'.xst','n255.other.xst', 'n255.badexample.xst', '-bad.example.xst', 'N.example.xst']:
        run(go, 'ca', 'hub', 'mid.key', keys[-1], '31', '24h', mid, wrong, fail=True)
    records = [f'{nodename(i)},{key},127.0.0.1:{2000+i},auto,0,0,0,10.1.0.{i},fd00::{i+1},-'
               for i, key in enumerate(keys)]
    run(go, 'ca', 'nodes', 'ca.key', 'nodes.xsn', '24h', *records)
    run(go, 'ca', 'nodes', 'ca.key', 'bad.xsn', '24h', *records, records[0], fail=True)
    raw = Path('nodes.xsn').read_bytes()
    nodes = base64.b64encode(raw).decode()
    text = f"""[Interface]
PrivateKey = {private}
Address = 10.77.0.2/15
TLSMode = legacy
ProviderRoot = {root}
Certificate = {chain}
# XNodes64 {nodes}
[Peer]
PublicKey = {keys[-1]}
Endpoint = {name}
AllowedIPs = 10.76.0.0/15
"""
    Path('good').write_text(text)
    for tool in [(c, 'xsteer-check', '--config'), (go, 'check')]:
        run(*tool, 'good')
        for bad in [text.replace(name,nodename(254)), text.replace(name,'127.0.0.1:2255'),
                    text.replace(keys[-1],keys[0]), text.replace(nodes,nodes[:-4]+'AAAA')]:
            Path('bad').write_text(bad)
            run(*tool, 'bad', fail=True)
    for src, dst, out in [((go,'link'), (c,'xsteer-bootstrap'), 'from-go'),
                          ((c,'xsteer-link'), (go,'bootstrap'), 'from-c')]:
        link = run(*src, 'good')
        assert len(link)==87475 and '127.0.0.1' not in link
        run(*dst, out, data=link+'\n')
        profile = Path(out).read_text()
        assert name in profile and nodes in profile and chain in profile
        run(c,'xsteer-check','--config',out)
        run(go,'check',out)
    print(f'XSC3 и XSN3, 256 нод, имя {len(name)} байт, выбор последней, отказ подмены и перенос C ↔ Go — ok')


os.umask(0o077)
for full in (False, True):
    with tempfile.TemporaryDirectory() as tmp:
        os.chdir(tmp)
        check(full)
