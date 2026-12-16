#!/usr/bin/env python3
"""D1 interop. Only loopback targets and disposable credentials."""
import argparse
import base64
import contextlib
import hashlib
import socket
import subprocess
import select
import os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from socks_loopback_test import host
from socks_provider_test import V4, address, command, login, connect, local_socket, peer_process, echo, tcp
from vless_loopback_test import ENV, UUID, eof
from vless_inbound_xray_test import XRAY_SHA256, datagrams, addresses

SING_SHA256 = "82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f"
SNI = "origin.test"
SID = "aabb334455668899"


def public(key):
    k = X25519PrivateKey.from_private_bytes(key).public_key()
    return base64.urlsafe_b64encode(k.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode().rstrip("=")


@contextlib.contextmanager
def client(binary, listener, *, sing=False, pbk=None, name=SNI, sid=SID, identity=UUID):
    with local_socket(socket.SOCK_STREAM, V4) as reserve:
        port = reserve.getsockname()[1]
    if sing:
        out = dict(type="vless", server=V4, server_port=listener, uuid=identity, packet_encoding="xudp")
        if pbk:
            out["tls"] = dict(enabled=True, server_name=name, utls=dict(enabled=True, fingerprint="chrome"),
                              reality=dict(enabled=True, public_key=pbk, short_id=sid))
        config = dict(log=dict(disabled=True), inbounds=[dict(type="socks", listen=V4, listen_port=port)],
                      outbounds=[out])
    else:
        stream = dict(network="tcp", security="none")
        if pbk:
            stream.update(security="reality", realitySettings=dict(serverName=name, fingerprint="chrome",
                                                                  password=pbk, shortId=sid))
        node = dict(address=V4, port=listener, users=[dict(id=identity, encryption="none")])
        config = dict(log=dict(loglevel="none"),
                      inbounds=[dict(listen=V4, port=port, protocol="socks", settings=dict(auth="noauth", udp=True, ip=V4))],
                      outbounds=[dict(protocol="vless", settings=dict(vnext=[node]), streamSettings=stream)])
    with peer_process(binary, "-c" if sing else "-config", config, port) as proxy:
        yield proxy


def denied(binary, listener, **kwargs):
    with local_socket(socket.SOCK_STREAM, V4) as sink, client(binary, listener, **kwargs) as proxy:
        sink.listen()
        with connect(proxy) as s:
            login(s)
            if command(s, 1, address(*sink.getsockname()))[0] == 0:
                try:
                    s.sendall(b"forbidden")
                    eof(s)
                except (BrokenPipeError, ConnectionResetError):
                    pass
        assert not select.select([sink], [], [], 0.1)[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tls", "xray", "sing", "legacy"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    for path, digest in [(args.xray, XRAY_SHA256), (args.sing, SING_SHA256)]:
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            parser.error(f"unexpected SHA-256 for {path.name}")
    key = os.urandom(32)
    env = dict(ENV, STEER_LAB_XUDP="1", STEER_LAB_REALITY_KEY=key.hex(), STEER_LAB_REALITY_SNI=SNI,
               STEER_LAB_REALITY_ID=SID)
    with host(args.tls, extra_env=env) as listener:
        for pq in (0, 1):
            with echo(socket.SOCK_STREAM) as (dst, _), connect(listener) as s:
                s.setblocking(True)
                subprocess.run([args.legacy, SNI, public(key), SID, UUID, str(dst), str(pq)],
                               stdin=s, timeout=6, check=True)
        for binary in (args.xray, args.sing):
            options = dict(sing=binary == args.sing, pbk=public(key))
            for bad in (dict(name="wrong.test"), dict(pbk=public(os.urandom(32))),
                        dict(sid="0000000000000000"), dict(identity="11111111-1111-4111-8111-111111111111")):
                denied(binary, listener, **dict(options, **bad))
            with client(binary, listener, sing=binary == args.sing, pbk=public(key)) as proxy:
                with echo(socket.SOCK_STREAM) as (dst, _):
                    tcp(proxy, dst, strict=False)
                addresses(proxy)
                datagrams(proxy)
                print(binary.name, "REALITY TCP and XUDP passed")


if __name__ == "__main__":
    main()
