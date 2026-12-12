#!/usr/bin/env python3
"""Проверка команд плагина и Go на локальном хабе без TUN."""
import hashlib
import os
from pathlib import Path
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


def check():
    root = run(go, 'ca', 'init', 'root')
    issuer = run(go, 'ca', 'init', 'issuer')
    parent = run(go, 'ca', 'intermediate', 'root', issuer, '31', '720h')
    assert Path('root').stat().st_mode & 0o777 == 0o600
    host, hpub = pair()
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
Certificate = {cert}
ServiceDir = {path}
Revoked = {known}
Revoked = {remote}
[Peer]
PublicKey = {pair()[1]}
AllowedIPs = 10.77.0.254/32
""")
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
PrivateKey = {priv}
Address = 10.77.0.2/24
ProviderRoot = {root}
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
                run(*fetch, '00'*32, out, fail=True)
                assert not out.exists()
                part = Path(str(out)+'.part')
                part.write_bytes(b'wrong')
                run(*fetch, digest, out, fail=True)
                assert not out.exists()
                part.write_bytes(blob[:7089])
                run(*fetch, digest, out)
                assert out.read_bytes() == blob and not part.exists()
                print(label, 'ok', flush=True)
    finally:
        hub.terminate()
        hub.wait(timeout=10)


with tempfile.TemporaryDirectory() as tmp:
    os.umask(0o077)
    os.chdir(tmp)
    check()
