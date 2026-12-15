#!/usr/bin/env python3
"""D1. Independent Xray as VLESS client, only loopback targets."""
import argparse
import contextlib
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
import ssl
from pathlib import Path
import select
import socket
import subprocess
import tempfile

from socks_loopback_test import host, server
from socks_provider_test import (PAYLOAD, V4, V6, address, associate, command, connect, echo, exact, exchange,
                                 local_socket, login, packet, peer_process, tcp)
from vless_loopback_test import ENV, UUID, eof, request

XRAY_SHA256 = "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d"


@contextlib.contextmanager
def client(binary, listener, identity=UUID, ca=None, name="origin.test"):
    with local_socket(socket.SOCK_STREAM, V4) as reserve:
        port = reserve.getsockname()[1]
    stream = {"network": "tcp", "security": "none"}
    if ca:
        stream.update(security="tls", tlsSettings={
            "serverName": name, "minVersion": "1.3", "maxVersion": "1.3",
            "disableSystemRoot": True, "certificates": [{"usage": "verify", "certificateFile": str(ca)}]})
    node = {"address": V4, "port": listener, "users": [{"id": identity, "encryption": "none"}]}
    config = {"log": {"loglevel": "none"},
              "inbounds": [{"listen": V4, "port": port, "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": V4}}],
              "outbounds": [{"protocol": "vless", "settings": {"vnext": [node]}, "streamSettings": stream}]}
    with peer_process(binary, "-config", config, port) as proxy:
        yield proxy


def rejected(binary, listener, **kwargs):
    with local_socket(socket.SOCK_STREAM, V4) as sink, client(binary, listener, **kwargs) as proxy:
        sink.listen()
        with connect(proxy) as s:
            login(s)
            if command(s, 1, address(*sink.getsockname()))[0] == 0:
                try:
                    s.sendall(b"forbidden")
                    eof(s)
                except BrokenPipeError:
                    pass
        assert not select.select([sink], [], [], 0.15)[0], "rejected flow reached target"


def addresses(proxy):
    for name in (V6, "destination.test"):
        with echo(socket.SOCK_STREAM, V6 if name == V6 else V4) as (port, _), connect(proxy) as s:
            login(s)
            assert command(s, 1, address(name, port))[0] == 0
            s.sendall(PAYLOAD)
            assert exact(s, len(PAYLOAD)) == PAYLOAD


def datagrams(proxy):
    for name in (V4, V6):
        with echo(socket.SOCK_DGRAM, name) as (port, traffic), associate(proxy) as (_, udp, relay):
            for body in (b"first", bytes(range(256)) * 4, b"last"):
                exchange(udp, relay, name, port, body)
            assert len(traffic) == 3


def classic(listener, ca):
    with contextlib.ExitStack() as stack:
        port, traffic = stack.enter_context(echo(socket.SOCK_DGRAM))
        s = stack.enter_context(connect(listener))
        if ca:
            ctx = ssl.create_default_context(cafile=str(ca))
            s = stack.enter_context(ctx.wrap_socket(s, server_hostname="origin.test"))
        s.sendall(request(port, command=2) + b"\0")
        s.sendall(b"\x03one\0\x03two")
        assert exact(s, 12) == b"\0\0\0\3one\0\3two"
        assert traffic == [b"one", b"two"]


def xudp_edges(listener, ca):
    """Split the first frame across reads. A later address must not replace the peer."""
    def frame(port, new):
        target = b"\x02" + port.to_bytes(2, "big") + address(V4, port)[:-2]
        meta = b"\0\0" + (b"\1" if new else b"\2") + b"\1" + target
        if new:
            meta += b"opaqueid"
        return len(meta).to_bytes(2, "big") + meta + b"\0\3udp"

    with contextlib.ExitStack() as stack:
        dst, traffic = stack.enter_context(echo(socket.SOCK_DGRAM))
        forbidden = stack.enter_context(local_socket(socket.SOCK_DGRAM, V4))
        s = stack.enter_context(connect(listener))
        if ca:
            ctx = ssl.create_default_context(cafile=str(ca))
            s = stack.enter_context(ctx.wrap_socket(s, server_hostname="origin.test"))
        head = request(dst, command=3)[:19]
        first = frame(dst, True)
        s.sendall(head + first[:1])
        for byte in first[1:]:
            s.sendall(bytes([byte]))
        assert exact(s, 13) == b"\0\0\0\4\0\0\2\1\0\3udp"
        s.sendall(frame(forbidden.getsockname()[1], False))
        eof(s)
        assert not select.select([forbidden], [], [], 0.1)[0] and traffic == [b"udp"]


def fragmented_tls(listener, ca):
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    with echo(socket.SOCK_STREAM) as (port, _), connect(listener) as raw:
        with ctx.wrap_socket(raw, server_hostname="origin.test") as s:
            header = request(port)
            for b in header[:-1]:
                s.sendall(bytes([b]))
            s.sendall(header[-1:] + PAYLOAD)
            assert exact(s, 2) == b"\0\0" and exact(s, len(PAYLOAD)) == PAYLOAD
            s.unwrap().close()


def half_close(listener, ca, legacy):
    """The target replies only after EOF. Xray is not on this path."""
    with echo(socket.SOCK_STREAM, after_fin=True) as (dst, _), connect(listener) as sock:
        if not ca:
            sock.setblocking(True)
            subprocess.run([legacy, UUID, str(dst)], stdin=sock, check=True, timeout=8)
            return
        ctx = ssl.create_default_context(cafile=str(ca))
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = ctx.wrap_bio(incoming, outgoing, server_hostname="origin.test")

        def flush():
            if outgoing.pending:
                sock.sendall(outgoing.read())

        def drive(fn, *args):
            while True:
                try:
                    value = fn(*args)
                    flush()
                    return value
                except ssl.SSLWantReadError:
                    flush()
                    data = sock.recv(16384)
                    assert data, "transport EOF before close_notify"
                    incoming.write(data)

        def read(n):
            data = bytearray()
            while len(data) < n:
                part = drive(tls.read, n - len(data))
                assert part, "early close_notify"
                data.extend(part)
            return data

        drive(tls.do_handshake)
        drive(tls.write, request(dst) + b"sample")
        assert read(2) == b"\0\0"
        try:
            tls.unwrap()
        except ssl.SSLWantReadError:
            flush()  # send only close_notify, then drain the peer response
        assert read(16) == b"after-fin:elpmas"
        try:
            assert drive(tls.read, 1) == b""
        except ssl.SSLZeroReturnError:
            pass  # clean peer close_notify, distinct from a truncated transport


def variant(binary, xray, legacy, directory=None):
    env = dict(ENV, STEER_LAB_XUDP="1")
    ca = None
    if directory:
        ca = directory / "good.pem"
        env.update(STEER_LAB_CERT=str(directory / "leaf.pem"), STEER_LAB_KEY=str(directory / "leaf.key"))
        bad = dict(os.environ, **env)
        bad["STEER_LAB_KEY"] = str(directory / "wrong.key")
        status = subprocess.run([binary, "direct"], env=bad, capture_output=True, timeout=5)
        assert status.returncode == 2 and not status.stdout, status
    with host(binary, extra_env=env) as listener:
        with echo(socket.SOCK_STREAM) as (target, _), client(xray, listener, ca=ca) as proxy:
            tcp(proxy, target, strict=False)
            addresses(proxy)
            datagrams(proxy)
        classic(listener, ca)
        xudp_edges(listener, ca)
        half_close(listener, ca, legacy)
        rejected(xray, listener, ca=ca, identity="11111111-1111-4111-8111-111111111111")
        if ca:
            fragmented_tls(listener, ca)
            rejected(xray, listener, ca=directory / "wrong.pem")
            rejected(xray, listener, ca=ca, name="wrong.test")
            with local_socket(socket.SOCK_STREAM, V4) as target, connect(listener) as s:
                target.listen()
                s.sendall(request(target.getsockname()[1]) + b"plaintext")
                try:
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                try:
                    assert s.recv(2) != b"\0\0"
                except ConnectionResetError:
                    pass
                assert not select.select([target], [], [], 0.15)[0]
        with echo(socket.SOCK_STREAM) as (target, _), client(xray, listener, ca=ca) as proxy:
            tcp(proxy, target, strict=False)
    with host(binary, policy="block", extra_env=env) as listener:
        rejected(xray, listener, ca=ca)
        with local_socket(socket.SOCK_DGRAM, V4) as sink, client(xray, listener, ca=ca) as proxy:
            with associate(proxy) as (_, udp, relay):
                udp.sendto(packet(*sink.getsockname(), b"forbidden"), relay)
                assert not select.select([sink], [], [], 0.5)[0]
    print("Xray -> VLESS inbound", "TLS 1.3" if ca else "plain", "TCP, UDP, XUDP, authentication and policy passed")


def tls_capacity(binary, directory):
    ctx = ssl.create_default_context(cafile=str(directory / "good.pem"))
    env = dict(ENV, STEER_LAB_CERT=str(directory / "leaf.pem"), STEER_LAB_KEY=str(directory / "leaf.key"))

    def exchange_one(_):
        with connect(port) as raw:
            with ctx.wrap_socket(raw, server_hostname="origin.test") as s:
                s.sendall(request(dst) + PAYLOAD)
                assert exact(s, 2) == bytes(2)
                assert exact(s, len(PAYLOAD)) == PAYLOAD
                s.unwrap().close()

    with host(binary, extra_env=env) as port, server() as dst:
        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(exchange_one, range(32)))
    with contextlib.ExitStack() as stack, host(binary, extra_env=env) as port:
        peers = [stack.enter_context(connect(port)) for _ in range(32)]
        for s in peers:
            s.sendall(b"\x16")
        with connect(port) as extra:
            extra.settimeout(2)
            eof(extra)
        assert not select.select(peers, [], [], 0)[0]
    print("TLS 32 exchanges, four clients, 32/33 admission and drain passed")


def main():
    from named_tls_xray_test import certs
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plain", "tls", "xray", "legacy"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if hashlib.sha256(args.xray.read_bytes()).hexdigest() != XRAY_SHA256:
        parser.error("D1 requires the pinned Xray 26.11.9 Linux amd64 executable")
    variant(args.plain, args.xray, args.legacy)
    with tempfile.TemporaryDirectory() as td:
        certs(Path(td))
        variant(args.tls, args.xray, args.legacy, Path(td))
        tls_capacity(args.tls, Path(td))


if __name__ == "__main__":
    main()
