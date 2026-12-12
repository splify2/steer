#!/usr/bin/env python3
"""Проверка команд плагина и Go на локальном хабе без TUN."""
import hashlib
import base64
import struct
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
                return
            raise RuntimeError(f'{name} не передал запрос')
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def check():
    root = run(go, 'ca', 'init', 'root')
    issuer = run(go, 'ca', 'init', 'issuer')
    parent = run(go, 'ca', 'intermediate', 'root', issuer, '31', '720h')
    assert Path('root').stat().st_mode & 0o777 == 0o600
    host, hpub = pair()
    dns, lossless = udp(), udp()
    live, livepub = pair()
    active = run(go, "ca", "device", "issuer", livepub, "25", "24h", parent)
    known, remote = pair()[1], pair()[1]
    cert = run(go, 'ca', 'hub', 'issuer', hpub, '31', '168h', parent)
    path = Path('objects').resolve()
    path.mkdir(mode=0o700)
    with socket.socket() as test:
        test.bind(('127.0.0.1', 0))
        port = test.getsockname()[1]
    Path('hub.conf').write_text(f"""[Interface]
PrivateKey = {host}
Address = 10.77.0.1/24
ListenPort = {port}
ProviderRoot = {root}
TLSMode = legacy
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
    blob = os.urandom(2**21+17)
    Path('blob').write_bytes(blob)
    digest = run(go, 'publish', path, 'blob')
    assert digest == hashlib.sha256(blob).hexdigest()
    run("openssl","genpkey","-algorithm","Ed25519","-out","updates.key")
    der=sp.check_output(["openssl","pkey","-in","updates.key","-pubout","-outform","DER"])
    pub=base64.b64encode(der[-32:]).decode()
    data=b"XSU1\x08s2p-test"+struct.pack(">Q",42)+bytes.fromhex(digest)
    Path("msg").write_bytes(data)
    sig=sp.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey","updates.key","-in","msg"])
    (path / "s2p-test.update").write_bytes(data+sig)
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
PrivateKey = {priv}
Address = 10.77.0.2/24
ProviderRoot = {root}
TLSMode = legacy
Transport = {proto}
Revoked = {known}
[Peer]
PublicKey = {hpub}
AllowedIPs = 10.77.0.0/24
Endpoint = 127.0.0.1:{port}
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
                run(*enroll)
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
                new=Path(label+".new")
                Path(str(new)+".part").write_bytes(b"xx"+blob[2:900000])
                if tool==c:
                    run(c,"xsteer-down",profile,digest,new)
                    args=(c,"xsteer-s2p",profile,"s2p-test",pub)
                    run(*args,"42",label+".old",fail=True)
                    assert run(*args,"41",label+".s2p")=="42"
                    assert Path(label+".s2p").read_bytes()==blob
                else:
                    run(go,"down",digest,"-c",profile,"-o",new,"-j","4")
                assert new.read_bytes()==blob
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
