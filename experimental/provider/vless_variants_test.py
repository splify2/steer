#!/usr/bin/env python3
"""D1 interop. Only loopback targets and disposable credentials."""
import argparse
import base64
import contextlib
import hashlib
import socket
import subprocess
import ssl
import uuid
import tempfile
import threading
import signal
from named_tls_xray_test import certs
import select
import os
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from socks_loopback_test import host, server, Echo, exact
from socks_provider_test import V4, address, command, login, connect, local_socket, peer_process, echo, tcp
from vless_loopback_test import ENV, UUID, eof, request
from vless_inbound_xray_test import XRAY_SHA256, datagrams, addresses

SING_SHA256 = "82b7f19e7e5b381d317d4396c1e5d7849ac123ba2719ca4feb9cf1a627befc0f"
SNI = "origin.test"
SID = "aabb334455668899"


def public(key):
    k = X25519PrivateKey.from_private_bytes(key).public_key()
    return base64.urlsafe_b64encode(k.public_bytes(Encoding.Raw, PublicFormat.Raw)).decode().rstrip("=")


@contextlib.contextmanager
def client(binary, listener, *, sing=False, pbk=None, name=SNI, sid=SID, identity=UUID, vision=False, ca=None, mux=False, encryption="none", no_aes=False):
    with local_socket(socket.SOCK_STREAM, V4) as reserve:
        port = reserve.getsockname()[1]
    if sing:
        out = dict(type="vless", server=V4, server_port=listener, uuid=identity, packet_encoding="xudp")
        if vision:
            out["flow"] = "xtls-rprx-vision"
        if ca:
            out["tls"] = dict(enabled=True, server_name=name, certificate_path=str(ca), min_version="1.3")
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
        if ca:
            stream.update(security="tls", tlsSettings=dict(serverName=name, minVersion="1.3",
                          disableSystemRoot=True, certificates=[dict(usage="verify", certificateFile=str(ca))]))
        user = dict(id=identity, encryption=encryption)
        if vision:
            user["flow"] = "xtls-rprx-vision"
        node = dict(address=V4, port=listener, users=[user])
        config = dict(log=dict(loglevel="none"),
                      inbounds=[dict(listen=V4, port=port, protocol="socks", settings=dict(auth="noauth", udp=True, ip=V4))],
                      outbounds=[dict(protocol="vless", settings=dict(vnext=[node]), streamSettings=stream)])
        if mux:
            config["outbounds"][0]["mux"] = dict(enabled=True, concurrency=8, xudpConcurrency=8)
    env=dict(os.environ,GODEBUG="cpu.aes=off") if no_aes else None
    with peer_process(binary, "-c" if sing else "-config", config, port, env=env) as proxy:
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


def inner_tls(proxy, directory):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(directory/"leaf.pem", directory/"leaf.key")

    class Target(Echo):
        def handle(self):
            with ctx.wrap_socket(self.request, server_side=True) as self.request:
                super().handle()

    with server(handler=Target) as port, connect(proxy) as s:
        login(s)
        assert command(s, 1, address(V4, port))[0] == 0
        client_tls = ssl.create_default_context(cafile=str(directory/"good.pem"))
        with client_tls.wrap_socket(s, server_hostname=SNI) as tunnel:
            for n in (1, 8192, 16384, 131072, 11):
                data = os.urandom(n)
                tunnel.sendall(data)
                assert exact(tunnel, n) == data


def split_direct(listener, ca):
    # The last bytes of padding belong to outer TLS. The next bytes are raw,
    # even if they reach the host in the same TCP segment as that record.
    ctx = ssl.create_default_context(cafile=str(ca))
    ident = uuid.UUID(UUID).bytes
    with server() as dst, connect(listener) as raw:
        with ctx.wrap_socket(raw, server_hostname=SNI) as s:
            header = request(dst, addon=b"\x0a\x10xtls-rprx-vision")
            s.sendall(header + ident[:1])
            s.sendall(ident[1:] + b"\x02\0\x03\0\x04abc12")
            s.sendall(b"34")
            fd = socket.socket(fileno=os.dup(s.fileno()))
            with fd:
                fd.settimeout(4)
                fd.sendall(b"raw")
                assert exact(s, 2) == bytes(2)
                assert exact(s, 16) == ident
                head = exact(s, 5)
                assert head[0] == 1
                body = exact(s, int.from_bytes(head[1:3], "big"))
                exact(s, int.from_bytes(head[3:], "big"))
                assert body + exact(s, 6-len(body)) == b"abcraw"
                fd.sendall(b"again")
                assert exact(s, 5) == b"again"


def visions(args, reality, pbk, directory):
    tls = dict(ENV, STEER_LAB_XUDP="1", STEER_LAB_CERT=str(directory/"leaf.pem"),
               STEER_LAB_KEY=str(directory/"leaf.key"))
    for mode, env, settings in (("REALITY", reality, dict(pbk=pbk)), ("TLS", tls, dict(ca=directory/"good.pem"))):
        with host(args.tls, extra_env=dict(env, STEER_LAB_VISION="1")) as listener:
            denied(args.xray, listener, **settings)
            if mode == "TLS":
                split_direct(listener, settings["ca"])
            for binary in (args.xray, args.sing):
                with client(binary, listener, sing=binary == args.sing, vision=True, **settings) as proxy:
                    with echo(socket.SOCK_STREAM) as (dst, _):
                        tcp(proxy, dst, strict=False)
                    inner_tls(proxy, directory)
                    datagrams(proxy)
                    print(binary.name, mode, "Vision TCP, nested TLS and XUDP passed", flush=True)


@contextlib.contextmanager
def transport_gate(listener, sizes=None):
    # Accept a fixed number of connections and check the queue for extras.
    # For 0-RTT compare bytes upstream before the first server byte.
    with local_socket(socket.SOCK_STREAM, V4) as gate:
        gate.listen()
        gate.settimeout(4)
        stop = threading.Event()
        errors = []

        def forward():
            try:
                for _ in range(1 if sizes is None else 2):
                    with gate.accept()[0] as peer, connect(listener) as upstream:
                        peer.settimeout(4)
                        sockets = (peer, upstream)
                        done = False
                        first = True
                        count = 0
                        while not done and not stop.is_set():
                            for s in select.select(sockets, [], [], 0.1)[0]:
                                data = s.recv(16384)
                                if not data:
                                    done = True
                                    break
                                if s is peer:
                                    count += len(data)
                                elif sizes is not None and first:
                                    sizes.append(count)
                                    first = False
                                (upstream if s is peer else peer).sendall(data)
            except OSError as exc:
                if not stop.is_set():
                    errors.append(exc)

        worker = threading.Thread(target=forward)
        worker.start()
        try:
            yield gate.getsockname()[1]
            assert not select.select([gate], [], [], 0)[0], "unexpected extra TCP connection"
        finally:
            stop.set()
            worker.join(6)
            assert not worker.is_alive() and not errors, errors


def multiplex(binary, xray, env, **settings):
    with host(binary, extra_env=dict(env, STEER_LAB_MUX="1")) as listener, transport_gate(listener) as gate:
        with client(xray, gate, mux=True, **settings) as proxy, server() as port, contextlib.ExitStack() as stack:
            peers = []
            for i in range(4):
                s = stack.enter_context(connect(proxy))
                login(s)
                assert command(s, 1, address(V4, port))[0] == 0
                s.sendall(bytes([i]))
                assert exact(s, 1) == bytes([i])
                peers.append(s)
            for i in range(3):
                blocks = [os.urandom(32000 + j) for j in range(len(peers))]
                for s, body in zip(peers, blocks):
                    s.sendall(body)
                for s, body in reversed(list(zip(peers, blocks))):
                    assert exact(s, len(body)) == body
                peers.pop().close()
    print("Xray Mux, four sessions on one transport", list(settings), flush=True)


def mux_edges(binary):
    def frame(i, status, dst=None, body=b"", udp=False):
        meta = i.to_bytes(2, "big") + bytes((status, bool(body)))
        if dst:
            meta += bytes((2 if udp else 1,)) + dst.to_bytes(2,"big") + address(V4, dst)[:-2]
        return len(meta).to_bytes(2,"big") + meta + (len(body).to_bytes(2,"big")+body if body else b"")

    def recv(s):
        head = exact(s, 6)
        assert head[:2] == b"\0\4"
        return (int.from_bytes(head[2:4], "big"), head[4], head[5],
                exact(s, int.from_bytes(exact(s, 2), "big")) if head[5] == 1 else b"")

    env = dict(ENV, STEER_LAB_MUX="1")
    head = request(1, command=3)[:19]
    with host(binary, extra_env=env) as l, server() as dst, connect(l) as s, echo(socket.SOCK_DGRAM) as (port, _):
        s.sendall(head)
        assert exact(s, 2) == bytes(2)
        for i in range(1, 9):
            for b in frame(i, 1, dst if i < 8 else port, bytes([i]), udp=i == 8):
                s.sendall(bytes([b]))
            assert recv(s) == (i, 2, 1, bytes([i]))
        s.sendall(frame(9,1,dst,b"extra"))
        assert recv(s) == (9,3,2,b"")
        s.sendall(frame(2,3) + frame(10,1,dst,b"new") + frame(8,2,body=b"udp"))
        assert {recv(s), recv(s)} == {(10,2,1,b"new"), (8,2,1,b"udp")}
        s.sendall(frame(8,2,dst,b"wrong",udp=True))
        assert recv(s) == (8,3,2,b"")
        s.sendall(frame(1,2,body=b"live"))
        assert recv(s) == (1,2,1,b"live")
        s.sendall(frame(1,1,dst))
        eof(s)
    with host(binary, policy="block", extra_env=env) as l, local_socket(socket.SOCK_STREAM,V4) as sink, connect(l) as s:
        sink.listen()
        s.sendall(head+frame(1,1,sink.getsockname()[1],b"bad"))
        assert exact(s, 2) == bytes(2) and recv(s) == (1,3,2,b"")
        assert not select.select([sink],[],[],0.1)[0]


def encrypted(args, directory, reality, pbk):
    private = os.urandom(32)
    pub = public(private)
    pair = subprocess.check_output([args.xray, "mlkem768"], text=True, timeout=5)
    keys = dict(line.split(": ", 1) for line in pair.splitlines() if ": " in line)
    seed = base64.urlsafe_b64decode(keys["Seed"] + "==")
    assert len(seed) == 64
    tls = dict(ENV, STEER_LAB_CERT=str(directory/"leaf.pem"), STEER_LAB_KEY=str(directory/"leaf.key"))
    pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((directory/"leaf.pem").read_text())).hexdigest()
    for mode in ("native", "xorpub", "random"):
        for transport, base, extra, secrets, public_keys, rtt in (
            ("TCP", ENV, {}, private.hex(), pub, "0rtt"),
            ("TLS", tls, dict(ca=directory/"good.pem"), seed.hex(), keys["Client"], "1rtt"),
            ("REALITY", reality, dict(pbk=pbk), ",".join((private.hex(), seed.hex(), private.hex())),
             ".".join((pub, keys["Client"], pub)), "0rtt"),
        ):
            env = dict(base, STEER_LAB_XUDP="1", STEER_LAB_VENC_MODE=mode, STEER_LAB_VENC_KEYS=secrets)
            if rtt == "0rtt":
                env["STEER_LAB_VENC_TICKETS"] = "1"
            enc = f"mlkem768x25519plus.{mode}.{rtt}.{public_keys}"
            with host(args.tls, extra_env=env) as listener:
                with client(args.xray, listener, encryption=enc, **extra) as proxy, server() as dst:
                    for _ in range(2):
                        tcp(proxy, dst, strict=False)
                    if transport == "TCP":
                        datagrams(proxy)
                if transport == "TCP":
                    sizes = []
                    with transport_gate(listener, sizes) as gate, server() as dst, client(args.xray, gate, encryption=enc) as proxy:
                        for _ in range(2):
                            with connect(proxy) as s:
                                login(s)
                                assert command(s, 1, address(V4, dst))[0] == 0
                                s.sendall(b"short")
                                assert exact(s, 5) == b"short"
                    assert len(sizes) == 2 and sizes[0] >= 1298 and 98 < sizes[1] < 256, sizes
                    denied(args.xray, listener, encryption=enc.replace(pub,public(os.urandom(32))))
                    denied(args.xray, listener)
                print("Xray encryption", transport, mode, rtt, "passed", flush=True)
            with host(args.tls, extra_env=dict(env, STEER_LAB_VISION="1")) as listener:
                security, auth = {"TCP": ("none", ""), "TLS": ("tls", pin), "REALITY": ("reality", pbk)}[transport]
                with server() as dst, echo(socket.SOCK_DGRAM) as (port, traffic):
                    subprocess.run([args.dialer, str(listener), str(dst), str(port), UUID, enc, security, auth],
                                   check=True, timeout=14)
                    assert len(traffic) == 4
                print("Steer Vision + encryption", transport, mode, rtt, "passed", flush=True)
                with client(args.xray, listener, encryption=enc, vision=True, **extra) as proxy:
                    with server() as dst:
                        tcp(proxy, dst, strict=False)
                    inner_tls(proxy, directory)
                    datagrams(proxy)
                print("Xray Vision + encryption", transport, mode, rtt, "passed", flush=True)
            with host(args.tls, extra_env=dict(env, STEER_LAB_VENC_REQUIRE_CHACHA="1")) as listener:
                with client(args.xray, listener, encryption=enc, no_aes=True, **extra) as proxy, server() as dst:
                    for _ in range(2):
                        tcp(proxy, dst, strict=False)
                    if transport == "TCP":
                        datagrams(proxy)
                print("Xray ChaCha20-Poly1305", transport, mode, rtt, "passed", flush=True)


def rotate(binary, xray, env, **settings):
    replacement = str(uuid.uuid4())
    env = dict(env, STEER_LAB_NEXT_UUID=replacement)
    with host(binary, extra_env=env, with_pid=True) as (listener, pid), server() as dst:
        with connect(listener) as partial, client(xray, listener, **settings) as proxy, connect(proxy) as held:
            partial.sendall(b"\x16" if settings.get("pbk") else b"\0")
            login(held)
            assert command(held, 1, address(V4, dst))[0] == 0
            held.sendall(b"before")
            assert exact(held, 6) == b"before"
            os.kill(pid, signal.SIGHUP)
            partial.settimeout(2)
            eof(partial)
            denied(xray, listener, **settings)
            with client(xray, listener, identity=replacement, **settings) as fresh:
                tcp(fresh, dst, strict=False)
            held.sendall(b"after")
            assert exact(held, 5) == b"after"
    print("VLESS generation switch", list(settings), flush=True)


def rotations(args, env, key):
    rotate(args.tls, args.xray, dict(env,STEER_LAB_VISION="1"), pbk=public(key), vision=True)
    rotate(args.plain, args.xray, dict(ENV,STEER_LAB_MUX="1"), mux=True)
    k = os.urandom(32)
    rotate(args.tls, args.xray, dict(ENV,STEER_LAB_VENC_MODE="native",STEER_LAB_VENC_KEYS=k.hex()),
           encryption="mlkem768x25519plus.native.1rtt."+public(k))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("plain", "tls", "xray", "sing", "legacy", "dialer"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    for path, digest in [(args.xray, XRAY_SHA256), (args.sing, SING_SHA256)]:
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            parser.error(f"unexpected SHA-256 for {path.name}")
    key = os.urandom(32)
    env = dict(ENV, STEER_LAB_XUDP="1", STEER_LAB_REALITY_KEY=key.hex(), STEER_LAB_REALITY_SNI=SNI,
               STEER_LAB_REALITY_ID=SID)
    rotations(args, env, key)
    with tempfile.TemporaryDirectory() as td:
        certs(Path(td))
        encrypted(args, Path(td), env, public(key))
        mux_edges(args.plain)
        multiplex(args.plain, args.xray, ENV)
        multiplex(args.tls, args.xray, env, pbk=public(key))
        multiplex(args.tls, args.xray, dict(ENV, STEER_LAB_CERT=td+"/leaf.pem", STEER_LAB_KEY=td+"/leaf.key"),
                  ca=Path(td)/"good.pem")
        visions(args, env, public(key), Path(td))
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
