#!/usr/bin/env python3
"""Проверка команд плагина и Go на локальном хабе без TUN."""
import base64
import hashlib
import os
from pathlib import Path
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

c, go = map(os.path.abspath, sys.argv[1:])


def run(*args, data='', fail=False):
    p = sp.run(args, input=data, text=True, capture_output=True, timeout=15)
    if bool(p.returncode) != fail:
        raise RuntimeError(f'{args[1]} код {p.returncode}, {p.stderr}')
    return p.stdout.strip()


def pair():
    private = run(go, 'genkey')
    return private, run(go, 'pubkey', data=private+'\n')


def udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    return sock


def bridge(tool, name, profile, upstream):
    with udp() as tmp:
        port = tmp.getsockname()[1]
    command = [tool, 'xsteer-'+name, profile, '--port'] if tool == c else [tool, name, profile]
    if name == 'dns':
        q = bytes.fromhex('12340100000100000000000001610000010001')
        a = bytes.fromhex('123481800001000100000000') + q[12:] + bytes.fromhex('c00c000100010000000a00047f000007')
    else:
        q = a = os.urandom(1100)
    proc = sp.Popen(command+[str(port)])
    try:
        # Петля с двумя сокетами. Внешнего DNS и сетевых служб здесь нет.
        with udp() as requester:
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(f'{name} завершился с кодом {proc.returncode}')
                requester.sendto(q, ('127.0.0.1', port))
                if not select.select([upstream], [], [], .15)[0]:
                    continue
                request, sender = upstream.recvfrom(4096)
                assert request == q
                upstream.sendto(a, sender)
                requester.settimeout(3)
                assert requester.recv(4096) == a
                if name == 'dns':
                    for first,kind,rr,rcode in [(b'aa',1,2,0),(b'aa',28,1,0),(b'zz',1,0,3)]:
                        query = q[:12]+b'\x02'+first+b'\x03lab\x03xst\0\0'+bytes([kind])+b'\0\1'
                        requester.sendto(query,('127.0.0.1',port))
                        ready = select.select([requester,upstream],[],[],3)[0]
                        assert ready == [requester], 'внутреннее имя попало к резолверу или нет ответа'
                        reply = requester.recv(4096)
                        assert reply[:2]==query[:2] and reply[3]==rcode and reply[7]==rr
                        assert reply[12:len(query)]==query[12:]
                        if rr==2:
                            assert reply.endswith(socket.inet_aton('10.77.0.1'))
                        if kind==28:
                            assert reply.endswith(socket.inet_pton(socket.AF_INET6,'fd00::1'))
                return
            raise RuntimeError(f'{name} не передал запрос')
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def check():
    root = run(go, 'ca', 'init', 'root', 'lab')
    issuer = run(go, 'ca', 'init', 'issuer')
    parent = run(go, 'ca', 'intermediate', 'root', issuer, '31', '720h')
    assert Path('root').stat().st_mode & 0o777 == 0o600
    host, hpub = pair()
    dns, lossless = udp(), udp()
    live, livepub = pair()
    active = run(go, "ca", "device", "issuer", livepub, "25", "24h", parent)
    known, remote = pair()[1], pair()[1]
    cert = run(go, 'ca', 'hub', 'issuer', hpub, '31', '168h', 'aa.lab.xst', parent)
    path = Path('objects').resolve()
    path.mkdir(mode=0o700)
    with socket.socket() as test:
        test.bind(('127.0.0.1', 0))
        port = test.getsockname()[1]
    # Существующий транспорт плагина проверяем только на петле.
    row = f'aa.lab.xst,{hpub},127.0.0.1:{port},auto,0,0,0,10.10.0.1,fd00::1,10.77.0.1'
    rest = [f'n{i}.lab.xst,'+base64.b64encode(i.to_bytes(32,'big')).decode()+
            f',192.0.2.1:{i},tcp,0,0,0' for i in range(1,256)]
    run(go, 'ca','nodes','root',path/'nodes.xsn','24h',row,*rest)
    run(go, 'ca','nodes','root','wrong.xsn','24h',row.replace('aa.', 'bb.'))
    nodes = base64.b64encode((path/'nodes.xsn').read_bytes()).decode()
    wrong = base64.b64encode(Path('wrong.xsn').read_bytes()).decode()
    Path('hub.conf').write_text(f"""[Interface]
TLSMode = legacy
PrivateKey = {host}
Address = 10.77.0.1/24
ListenPort = {port}
ProviderRoot = {root}
Certificate = {cert}
ServiceDir = {path}
Revoked = {known}
Revoked = {remote}
ResolverPort = {dns.getsockname()[1]}
LosslessPort = {lossless.getsockname()[1]}
[Peer]
PublicKey = {livepub}
AllowedIPs = 10.77.0.254/32
""")
    # Обе подписи по отдельности действительны, но имя вне разрешённого поддерева.
    run(go, 'ca', 'hub', 'issuer', hpub, '31', '168h', 'aa.evillab.xst', parent, fail=True)
    leaf = run(go, 'ca', 'hub', 'issuer', hpub, '31', '168h', 'aa.evillab.xst')
    common = Path('hub.conf').read_text().replace(f'LosslessPort = {lossless.getsockname()[1]}\n','')
    Path('common.conf').write_text(common)
    Path('outside.conf').write_text(common.replace(cert,parent+leaf))
    run(c, 'xsteer-check','--config','common.conf')
    run(c, 'xsteer-check','--config','outside.conf',fail=True)
    run(go,'check','outside.conf',fail=True)
    blob = os.urandom(196613)
    Path('blob').write_bytes(blob)
    digest = run(go, 'publish', path, 'blob')
    assert digest == hashlib.sha256(blob).hexdigest()
    # В режиме с корнем нет сырых сокетов и не требуется менять firewall.
    Path('nft').write_text('#!/bin/sh\n: >called\nexit 1\n')
    Path('nft').chmod(0o700)
    env = dict(os.environ, PATH=str(Path.cwd()))
    hub = sp.Popen([go, 'hub', 'hub.conf', '--no-tun', '--workers', '1', '--crypto', 'go'], env=env)
    try:
        for i in range(100):
            if hub.poll() is not None:
                raise RuntimeError('хаб остановился')
            try:
                with socket.create_connection(('127.0.0.1', port), 0.1):
                    break
            except OSError:
                time.sleep(.05)
        assert not Path('called').exists(), 'обращение к nft'
        for proto in ('tcp', 'quic'):
            for tool in (c, go):
                label = proto + ('-c' if tool == c else '-go')
                priv, key = pair()
                profile = Path(label+'.conf')
                profile.write_text(f"""[Interface]
TLSMode = legacy
# XNodes64 {nodes}
PrivateKey = {priv}
Address = 10.77.0.2/24
ProviderRoot = {root}
Transport = {proto}
Revoked = {known}
[Peer]
PublicKey = {hpub}
AllowedIPs = 10.77.0.0/24
Endpoint = aa.lab.xst
""")
                dest = Path(label+'.issued')
                prefix = 'xsteer-' if tool == c else ''
                empty = Path(label+'.invalid')
                empty.write_text(profile.read_text().replace(root, 'A'*43+'='))
                run(c, 'xsteer-check', '--config', empty, fail=True)
                run(go, 'check', empty, fail=True)
                enroll = (tool, prefix+'enroll', profile, dest)
                run(*enroll, fail=True)
                assert not dest.exists()
                chain = run(go, 'ca', 'device', 'issuer', key, '27', '24h', parent)
                run(go, 'approve', path, key, chain, '10.77.0.7/24')
                # Валидная подпись каталога и тот же ключ. У сервера другое имя.
                renamed = Path(label+'.renamed')
                renamed.write_text(profile.read_text().replace(nodes,wrong).replace('aa.lab.xst','bb.lab.xst'))
                run(tool, prefix+'enroll',renamed,dest,fail=True)
                assert not dest.exists()
                run(*enroll)
                assert 'TLSMode = legacy' in dest.read_text()
                assert 'Endpoint = aa.lab.xst' in dest.read_text()
                if proto=='tcp':
                    exported=run(go,'link',dest)
                    assert len(exported)==87478
                    copy=Path(label+'.import')
                    run(c,'xsteer-bootstrap',copy,data=exported+'\n')
                    assert 'Endpoint = aa.lab.xst' in copy.read_text()
                    back = run(c,'xsteer-link',copy)
                    assert len(back)==87478
                    returned=Path(label+'.returned')
                    run(go,'bootstrap',returned,data=back+'\n')
                    assert 'Endpoint = aa.lab.xst' in returned.read_text()
                assert '10.77.0.7/24' in dest.read_text()
                for checker in ((go, 'check'), (c, 'xsteer-check', '--config')):
                    assert priv not in run(*checker, dest)
                    bad = Path(label+'.revoked')
                    bad.write_text(dest.read_text().replace('[Interface]', '[Interface]\n'+run(go, 'ca', 'revoke', issuer)))
                    run(*checker, bad, fail=True)
                refreshed = Path(label+'.list')
                run(tool, prefix+'revocations', profile, refreshed, fail=True)
                assert not refreshed.exists()
                run(tool, prefix+'revocations', dest, refreshed)
                updated = refreshed.read_text()
                assert updated.count(known) == updated.count(remote) == 1
                assert remote not in dest.read_text()
                fetch = (tool, prefix+'fetch', profile)
                out = Path(label+'.pkg')
                foreign = Path(label+'.foreign')
                foreign.write_text(profile.read_text().replace(root, issuer))
                run(tool, prefix+'fetch', foreign, digest, out, fail=True)
                assert not out.exists()
                run(*fetch, '00'*32, out, fail=True)
                assert not out.exists()
                part = Path(str(out)+'.part')
                part.write_bytes(b'wrong')
                run(*fetch, digest, out, fail=True)
                assert not out.exists()
                part.write_bytes(blob[:7089])
                run(*fetch, digest, out)
                assert out.read_bytes() == blob and not part.exists()
                signed = Path(label+'.signed')
                signed.write_text(profile.read_text().replace(priv, live).replace('10.77.0.2/', '10.77.0.254/').replace(
                    '[Interface]', '[Interface]\nCertificate = '+active))
                run(tool, prefix+'revocations', signed, label+'.denied', fail=True)
                assert not Path(label+'.denied').exists()
                bridge(tool, 'dns', signed, dns)
                if proto == 'quic':
                    bridge(tool, 'lossless', signed, lossless)
                print(label, 'ok', flush=True)
    finally:
        hub.terminate()
        hub.wait(timeout=10)
        dns.close()
        lossless.close()


with tempfile.TemporaryDirectory() as tmp:
    os.umask(0o077)
    os.chdir(tmp)
    check()
