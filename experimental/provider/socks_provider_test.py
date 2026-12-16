"""Linux B2 gate: route-registry TCP/UDP, explicit Xray and sing-box peers."""
import argparse
import contextlib
import hashlib
import json
import os
import select
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time

V4 = "127.0.0.1"
V6 = "::1"
USER = "b2-lab-user"
PASS = "b2-lab-password"
ZERO = b"\x01" + b"\0" * 6
PAYLOAD = bytes(range(256)) * 1024 + b"last\x00\xff"


def exact(s, n):
    data = bytearray()
    while len(data) < n:
        part = s.recv(n - len(data))
        assert part, (len(data), n, "unexpected EOF")
        data += part
    return bytes(data)


def address(host, port):
    try:
        addr = b"\x01" + socket.inet_pton(socket.AF_INET, host)
    except OSError:
        try:
            addr = b"\x04" + socket.inet_pton(socket.AF_INET6, host)
        except OSError:
            name = host.encode("ascii")
            addr = b"\x03" + bytes([len(name)]) + name
    return addr + struct.pack("!H", port)


def read_address(read):
    kind = read(1)[0]
    if kind == 3:
        host = read(read(1)[0]).decode("ascii")
    else:
        family, size = {1: (socket.AF_INET, 4), 4: (socket.AF_INET6, 16)}[kind]
        host = socket.inet_ntop(family, read(size))
    return host, struct.unpack("!H", read(2))[0]


def command(s, cmd, addr):
    s.sendall(bytes([5, cmd, 0]) + addr)
    v, rep, rsv = exact(s, 3)
    assert (v, rsv) == (5, 0)
    return rep, read_address(lambda n: exact(s, n))


def login(s, password=None, expect=True):
    s.sendall(b"\x05\x01" + (b"\x00" if password is None else b"\x02"))
    assert exact(s, 2) == (b"\x05\x00" if password is None else b"\x05\x02")
    if password is not None:
        s.sendall(b"\x01" + bytes([len(USER)]) + USER.encode() + bytes([len(password)]) + password.encode())
        reply = exact(s, 2)
        assert reply[0] == 1 and (reply[1] == 0) == expect, reply
        if not expect:
            assert s.recv(1) == b""


def connect(port, host=V4):
    return socket.create_connection((host, port), timeout=5)


def sockaddr(host, port):
    return (host, port) if ":" not in host else (host, port, 0, 0)


def local_socket(kind, host):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, kind)
    s.bind(sockaddr(host, 0))
    return s


@contextlib.contextmanager
def echo(kind, host=V4, after_fin=False):
    stop, errors, traffic = threading.Event(), [], []
    with local_socket(kind, host) as sock:
        sock.settimeout(0.1)
        if kind == socket.SOCK_STREAM:
            sock.listen()

        def run():
            try:
                while not stop.is_set():
                    try:
                        if kind == socket.SOCK_DGRAM:
                            data, peer = sock.recvfrom(65535)
                            traffic.append(data)
                            sock.sendto(data, peer)
                            continue
                        conn, _ = sock.accept()
                    except socket.timeout:
                        continue
                    with conn:
                        conn.settimeout(5)
                        received = bytearray()
                        while True:
                            block = conn.recv(4096)
                            if not block:
                                break
                            received += block
                            if not after_fin:
                                conn.sendall(block)
                        traffic.append(bytes(received))
                        if after_fin:
                            conn.sendall(b"after-fin:" + received[::-1])
                        conn.shutdown(socket.SHUT_WR)
            except OSError as exc:
                errors.append(exc)

        worker = threading.Thread(target=run)
        worker.start()
        try:
            yield sock.getsockname()[1], traffic
        finally:
            stop.set()
            worker.join(timeout=6)
            assert not worker.is_alive() and not errors, errors


@contextlib.contextmanager
def steer(binary, *, mode="direct", auth=False, upstream=None, upstream_password=None,
          upstream_host=V4, idle=None, host=V4):
    env = {k: v for k, v in os.environ.items() if not k.startswith("STEER_LAB_")}
    env["STEER_LAB_SOCKS_STATS"] = "1"
    if auth:
        env.update(STEER_LAB_USER=USER, STEER_LAB_PASSWORD=PASS)
    if upstream is not None:
        env.update(STEER_LAB_SOCKS_UPSTREAM=upstream_host, STEER_LAB_SOCKS_UPSTREAM_PORT=str(upstream))
    if upstream_password is not None:
        env.update(STEER_LAB_SOCKS_UPSTREAM_USER=USER, STEER_LAB_SOCKS_UPSTREAM_PASSWORD=upstream_password)
    if idle is not None:
        env["STEER_LAB_SOCKS_UDP_IDLE_MS"] = str(idle)
    with subprocess.Popen([binary, mode, host], env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as proc:
        report = {}
        try:
            assert select.select([proc.stdout], [], [], 5)[0], "Steer readiness deadline"
            line = proc.stdout.readline()
            assert line.startswith("PORT "), (line, proc.poll(), proc.stderr.read() if proc.poll() is not None else "")
            yield int(line.split()[1]), proc.pid, report
        finally:
            if proc.poll() is None:
                proc.terminate()
            try:
                _, err = proc.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, err = proc.communicate(timeout=5)
                raise AssertionError(f"Steer failed to drain: {err}")
            assert proc.returncode == 0, (proc.returncode, err)
            assert err.startswith("SOCKS UDP drops ") and len(err.splitlines()) == 1, err
            report.update((key, int(value)) for key, value in (x.split("=") for x in err.split()[3:]))


def tcp(proxy, target, password=None, *, strict=True):
    with connect(proxy) as s:
        login(s, password)
        assert command(s, 1, address(V4, target))[0] == 0
        s.sendall(PAYLOAD)
        if strict:
            s.shutdown(socket.SHUT_WR)
            assert exact(s, len(PAYLOAD) + 10) == b"after-fin:" + PAYLOAD[::-1]
        else:
            assert exact(s, len(PAYLOAD)) == PAYLOAD
            s.shutdown(socket.SHUT_WR)
        assert s.recv(1) == b""


@contextlib.contextmanager
def associate(proxy, password=None, *, hint=None, proxy_host=V4):
    with connect(proxy, proxy_host) as control, local_socket(socket.SOCK_DGRAM, proxy_host) as udp:
        udp.settimeout(3)
        login(control, password)
        rep, relay = command(control, 3, hint if hint is not None else ZERO)
        assert rep == 0 and relay[1] != 0, (rep, relay)
        if relay[0] in ("0.0.0.0", "::"):
            relay = (proxy_host, relay[1])
        yield control, udp, sockaddr(*relay)


def packet(host, port, data, frag=0):
    return bytes([0, 0, frag]) + address(host, port) + data


def exchange(udp, relay, host, port, payload):
    udp.sendto(packet(host, port, payload), relay)
    data, origin = udp.recvfrom(65535)
    assert origin[:2] == relay[:2] and data[:3] == b"\0" * 3
    at = 3

    def read(n):
        nonlocal at
        out = data[at:at + n]
        at += n
        assert len(out) == n
        return out

    reply_host, reply_port = read_address(read)
    assert reply_port == port and (host == "localhost" or reply_host == host), (reply_host, reply_port)
    assert data[at:] == payload, (len(data[at:]), len(payload))


def silent(udp, relay, data):
    timeout = udp.gettimeout()
    udp.settimeout(0.18)
    try:
        udp.sendto(data, relay)
        try:
            raise AssertionError(("unexpected datagram", udp.recvfrom(128)))
        except (socket.timeout, ConnectionRefusedError):
            pass
    finally:
        udp.settimeout(timeout)


def resources(pid):
    return tuple(len(os.listdir(f"/proc/{pid}/{key}")) for key in ("fd", "task"))


def until_resources(pid, expected):
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if resources(pid) == expected:
            return
        time.sleep(0.02)
    raise AssertionError(("resource leak", resources(pid), expected))


def standalone(binary):
    with echo(socket.SOCK_STREAM, after_fin=True) as (port, traffic):
        with steer(binary, auth=True) as (proxy, _, _):
            tcp(proxy, port, PASS)
        assert traffic == [PAYLOAD]
    with echo(socket.SOCK_DGRAM) as (port, seen), echo(socket.SOCK_DGRAM, V6) as (port6, seen6):
        with steer(binary, auth=True) as (proxy, pid, report):
            base = resources(pid)
            with connect(proxy) as s:
                login(s, "wrong", expect=False)
            with associate(proxy, PASS) as (control, udp, relay):
                exchange(udp, relay, V4, port, b"v4" + PAYLOAD[:2048])
                exchange(udp, relay, V6, port6, b"v6\x00")
                exchange(udp, relay, "localhost", port, b"domain")
                exchange(udp, relay, V4, port, b"")
                exchange(udp, relay, V4, port, PAYLOAD[:16384])
                silent(udp, relay, packet(V4, port, b"frag", 0x81))
                silent(udp, relay, packet(V4, port, b"x" * 16385))
                silent(udp, relay, packet(V4, port, b"x" * 17000))
                silent(udp, relay, b"\0\0\0\x04\x00")
                with local_socket(socket.SOCK_DGRAM, V4) as intruder:
                    silent(intruder, relay, packet(V4, port, b"wrong sender"))
                exchange(udp, relay, V4, port, b"after-drops")
                control.shutdown(socket.SHUT_WR)
                assert control.recv(1) == b""
                until_resources(pid, base)
                silent(udp, relay, packet(V4, port, b"after-control-fin"))
            with connect(proxy) as control, local_socket(socket.SOCK_DGRAM, V4) as udp:
                udp.settimeout(3)
                login(control, PASS)
                rep, relay = command(control, 3, address(V4, udp.getsockname()[1]))
                assert rep == 0
                with local_socket(socket.SOCK_DGRAM, V4) as intruder:
                    silent(intruder, relay, packet(V4, port, b"wrong sender before first datagram"))
                exchange(udp, relay, V4, port, b"explicit-port")
            with connect(proxy) as control:
                login(control, PASS)
                assert command(control, 3, address("127.0.0.2", 0))[0] == 2
            with contextlib.ExitStack() as stack:
                for _ in range(16):
                    stack.enter_context(associate(proxy, PASS))
                with connect(proxy) as s:
                    login(s, PASS)
                    assert command(s, 3, ZERO)[0] == 1
            until_resources(pid, base)
            for i in range(24):
                with associate(proxy, PASS) as (_, udp, relay):
                    exchange(udp, relay, V4, port, b"cycle" + bytes([i]))
            until_resources(pid, base)
        assert seen6 == [b"v6\x00"]
        assert seen == [b"v4" + PAYLOAD[:2048], b"domain", b"", PAYLOAD[:16384], b"after-drops", b"explicit-port"] + [
            b"cycle" + bytes([i]) for i in range(24)], seen
        assert report["fragments"] == 1 and report["oversized"] == 2 and report["invalid"] >= 2, report
        with steer(binary, mode="block") as (proxy, _, report):
            with associate(proxy) as (_, udp, relay):
                silent(udp, relay, packet(V4, port, b"policy-denied"))
        assert report["policy"] == 1 and b"policy-denied" not in seen, report
        with steer(binary, idle=350) as (proxy, pid, _):
            base = resources(pid)
            with associate(proxy) as (control, udp, relay):
                for _ in range(4):
                    time.sleep(0.12)
                    exchange(udp, relay, V4, port, b"keep-alive")
                assert control.recv(1) == b""
                until_resources(pid, base)
                silent(udp, relay, packet(V4, port, b"expired"))
        assert b"expired" not in seen
        with steer(binary, host=V6) as (proxy, _, _):
            with associate(proxy, proxy_host=V6) as (_, udp, relay):
                exchange(udp, relay, V4, port, b"ipv6-relay")
    print("PASS inbound: TCP response after FIN, UDP IPv4/IPv6/domain, auth, policy, FRAG, bounds, control FIN, idle, 24 fd/thread cycles", flush=True)


def chained(binary):
    with echo(socket.SOCK_STREAM, after_fin=True) as (target, tcp_seen), echo(socket.SOCK_DGRAM) as (port, udp_seen), \
         echo(socket.SOCK_DGRAM, V6) as (port6, _):
        for auth in (False, True):
            with steer(binary, auth=auth) as (up, up_pid, _):
                upstream_base = resources(up_pid)
                kw = {"upstream": up, "upstream_password": PASS if auth else None}
                with steer(binary, **kw) as (proxy, pid, _):
                    base = resources(pid)
                    tcp(proxy, target)
                    for i in range(12):
                        with associate(proxy) as (_, udp, relay):
                            exchange(udp, relay, V4, port, bytes([i]))
                            if i == 0:
                                exchange(udp, relay, V6, port6, b"outbound-v6")
                                exchange(udp, relay, "localhost", port, b"outbound-domain")
                    until_resources(pid, base)
                    until_resources(up_pid, upstream_base)
                with steer(binary, mode="block", **kw) as (proxy, _, report):
                    with connect(proxy) as s:
                        login(s)
                        assert command(s, 1, address(V4, target))[0] == 2
                    with associate(proxy) as (_, udp, relay):
                        silent(udp, relay, packet(V4, port, b"blocked-detour"))
                assert report["policy"] == 1
                if auth:
                    with steer(binary, upstream=up, upstream_password="wrong") as (proxy, pid, _):
                        base = resources(pid)
                        with connect(proxy) as s:
                            login(s)
                            assert command(s, 1, address(V4, target))[0] != 0
                        with associate(proxy) as (_, udp, relay):
                            silent(udp, relay, packet(V4, port, b"bad-upstream-auth"))
                        until_resources(pid, base)
                until_resources(up_pid, upstream_base)
        with steer(binary, host=V6) as (up, _, _), steer(binary, upstream=up, upstream_host=V6) as (proxy, _, _):
            with associate(proxy) as (_, udp, relay):
                exchange(udp, relay, V4, port, b"ipv6-upstream")
        assert tcp_seen == [PAYLOAD, PAYLOAD]
        assert udp_seen == ([b"\x00", b"outbound-domain"] + [bytes([i]) for i in range(1, 12)]) * 2 + [b"ipv6-upstream"]
    print("PASS outbound: TCP response after FIN, UDP IPv4/IPv6/domain, auth/noauth, bad auth, block, 24 fd/thread cycles", flush=True)


def outbound_faults(binary):
    with local_socket(socket.SOCK_STREAM, V4) as listener, local_socket(socket.SOCK_DGRAM, V4) as upstream_udp:
        listener.listen()
        listener.settimeout(3)
        upstream_udp.settimeout(3)
        up = listener.getsockname()[1]
        dest = address(V4, 49152)
        with steer(binary, upstream=up) as (proxy, pid, report):
            base = resources(pid)
            with associate(proxy) as (_, udp, relay):
                udp.sendto(b"\0\0\0" + dest + b"through-relay", relay)
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    assert exact(conn, 3) == b"\x05\x01\x00"
                    conn.sendall(b"\x05")
                    time.sleep(0.02)
                    conn.sendall(b"\x00")
                    assert exact(conn, 10) == b"\x05\x03\x00" + ZERO
                    # BND.ADDR 0.0.0.0 must use the TCP peer, preserving BND.PORT.
                    reply = b"\x05\0\0" + address("0.0.0.0", upstream_udp.getsockname()[1])
                    for byte in reply:
                        conn.sendall(bytes([byte]))
                        time.sleep(0.005)
                    wire, sender = upstream_udp.recvfrom(1024)
                    assert wire == b"\0\0\0" + dest + b"through-relay"
                    upstream_udp.sendto(b"\0\0\1" + dest + b"dropped-fragment", sender)
                    upstream_udp.sendto(b"\0\0\0" + dest + b"valid-reply", sender)
                    assert udp.recvfrom(1024)[0] == b"\0\0\0" + dest + b"valid-reply"
                    conn.shutdown(socket.SHUT_WR)
                    assert conn.recv(1) == b""  # Steer closes both ends of this upstream association.
                    upstream_udp.sendto(b"\0\0\0" + dest + b"after-upstream-fin", sender)
                    silent(udp, relay, b"invalid")
            until_resources(pid, base)
            with associate(proxy) as (control, udp, relay):
                udp.sendto(b"\0\0\0" + dest + b"cancel-pending-open", relay)
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(3)
                    assert exact(conn, 3) == b"\x05\x01\x00"
                    control.shutdown(socket.SHUT_WR)
                    assert control.recv(1) == b""
                    assert conn.recv(1) == b""  # Cancel removes a stalled bootstrap handshake.
            until_resources(pid, base)
        assert report["fragments"] == 1, report
    print("PASS outbound faults: fragmented SOCKS replies, wildcard relay, FRAG, upstream FIN, cancel pending UDP open", flush=True)


@contextlib.contextmanager
def xray(binary, *, upstream=None, auth=False):
    with local_socket(socket.SOCK_STREAM, V4) as reserve:
        port = reserve.getsockname()[1]
    inbound = {"auth": "noauth", "udp": True, "ip": V4}
    if auth and upstream is None:
        inbound.update(auth="password", accounts=[{"user": USER, "pass": PASS}])
    outbound = {"protocol": "freedom"}
    if upstream is not None:
        server = {"address": V4, "port": upstream}
        if auth:
            server["users"] = [{"user": USER, "pass": PASS}]
        outbound = {"protocol": "socks", "settings": {"servers": [server]}}
    config = {"log": {"loglevel": "none"}, "inbounds": [{"listen": V4, "port": port,
              "protocol": "socks", "settings": inbound}], "outbounds": [outbound]}
    with peer_process(binary, "-config", config, port) as proxy:
        yield proxy


@contextlib.contextmanager
def sing_box(binary, *, upstream=None, auth=False):
    with local_socket(socket.SOCK_STREAM, V4) as reserve:
        port = reserve.getsockname()[1]
    inbound = {"type": "socks", "listen": V4, "listen_port": port}
    outbound = {"type": "direct"}
    credentials = {"username": USER, "password": PASS}
    if upstream is not None:
        outbound = {"type": "socks", "server": V4, "server_port": upstream, "version": "5"}
        if auth:
            outbound.update(credentials)
    elif auth:
        inbound["users"] = [credentials]
    # Keep the domain arm independent of the host resolver and external DNS.
    config = {"log": {"disabled": True}, "inbounds": [inbound], "outbounds": [outbound],
              "dns": {"servers": [{"type": "hosts", "tag": "local",
                                    "predefined": {"localhost": [V4]}}]},
              "route": {"default_domain_resolver": "local"}}
    with peer_process(binary, "-c", config, port) as proxy:
        yield proxy


@contextlib.contextmanager
def peer_process(binary, option, config, port, *, env=None):
    with tempfile.TemporaryDirectory(prefix="steer-b2-peer-") as temp:
        path = Path(temp) / "peer.json"
        path.write_text(json.dumps(config))
        with subprocess.Popen([binary, "run", option, path], env=env, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(150):
                    assert proc.poll() is None, f"{binary} exited before readiness"
                    try:
                        with connect(port):
                            break
                    except OSError:
                        time.sleep(0.02)
                else:
                    raise AssertionError(f"{binary} readiness deadline")
                yield port
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=4)


def interop(binary, peer_bin, peer, name):
    version = subprocess.check_output([peer_bin, "version"], text=True, timeout=5).splitlines()[0]
    print(version, "sha256=", hashlib.sha256(Path(peer_bin).read_bytes()).hexdigest(), flush=True)
    for auth in (False, True):
        with echo(socket.SOCK_STREAM) as (target, seen), echo(socket.SOCK_DGRAM) as (port, datagrams), \
             echo(socket.SOCK_DGRAM, V6) as (port6, datagrams6):
            with steer(binary, auth=auth) as (up, _, _), peer(peer_bin, upstream=up, auth=auth) as proxy:
                tcp(proxy, target, strict=False)
                with associate(proxy) as (_, udp, relay):
                    exchange(udp, relay, V4, port, b"peer-to-steer\x00\xff")
                    exchange(udp, relay, V6, port6, b"peer-to-steer-v6")
                    exchange(udp, relay, "localhost", port, b"peer-to-steer-domain")
            with peer(peer_bin, auth=auth) as up, steer(binary, upstream=up,
                    upstream_password=PASS if auth else None) as (proxy, _, _):
                tcp(proxy, target, strict=False)
                with associate(proxy) as (_, udp, relay):
                    exchange(udp, relay, V4, port, b"steer-to-peer\x00\xff")
                    exchange(udp, relay, V6, port6, b"steer-to-peer-v6")
                    exchange(udp, relay, "localhost", port, b"steer-to-peer-domain")
            assert seen == [PAYLOAD, PAYLOAD]
            assert datagrams == [b"peer-to-steer\x00\xff", b"peer-to-steer-domain",
                                 b"steer-to-peer\x00\xff", b"steer-to-peer-domain"]
            assert datagrams6 == [b"peer-to-steer-v6", b"steer-to-peer-v6"]
        print(f"PASS {name} ⇄ Steer: TCP byte integrity/EOF + UDP IPv4/IPv6/domain, auth={auth}", flush=True)


def configured(binary):
    from prototype_test import core, free_port, listener

    proxy = free_port()
    document = {"prototype": "steer-linux-v1", "listeners": [listener("socks", proxy)],
                "routing": {"default": "direct", "rules": [
                    {"id": "deny-domain-before-dns", "domain": "localhost", "action": "block"}]}}
    with tempfile.TemporaryDirectory() as work, echo(socket.SOCK_DGRAM) as (port, seen):
        with core(binary, work, document), associate(proxy) as (_, udp, relay):
            exchange(udp, relay, V4, port, b"numeric-allowed")
            silent(udp, relay, packet("localhost", port, b"domain-denied"))
            exchange(udp, relay, V4, port, b"numeric-still-allowed")
        assert seen == [b"numeric-allowed", b"numeric-still-allowed"]
    proxy = free_port()
    v3 = f"""version: 3
plugin_remotes:
  local: {{url: https://github.com/splify2/steer-protocols, trust: steer-linked-prototype-v1}}
plugins:
  proxy: {{remote: local, package: steer-protocols, version: "0.0.0"}}
inbounds:
  socks-local: {{plugin: 'socks:proxy', options: {{}}, flow: [stream], listen: {{address: 127.0.0.1, port: {proxy}}}}}
outbounds:
  internet: {{type: direct, flow: [stream]}}
routing:
  default: internet
  rules: []
"""
    with tempfile.TemporaryDirectory() as work, core(binary, work, v3), connect(proxy) as s:
        login(s)
        assert command(s, 3, ZERO)[0] == 7
    print("PASS configured SOCKS: per-target policy before DNS; linked v3 remains stream-only", flush=True)


def diagnostic_after_fin(binary, peer_bin, peer, name):
    # A reply generated only after EOF distinguishes half-close from an
    # ordinary request/reply. The peer-only case controls for upstream behavior.
    failures = []
    cases = (f"{name} -> Steer", f"Steer -> {name}", f"{name} -> direct (no Steer)")
    for i, direction in enumerate(cases):
        try:
            with contextlib.ExitStack() as stack:
                target, _ = stack.enter_context(echo(socket.SOCK_STREAM, after_fin=True))
                if i == 0:
                    up, _, _ = stack.enter_context(steer(binary))
                    proxy = stack.enter_context(peer(peer_bin, upstream=up))
                else:
                    proxy = stack.enter_context(peer(peer_bin))
                    if i == 1:
                        proxy, _, _ = stack.enter_context(steer(binary, upstream=proxy))
                tcp(proxy, target)
            print(f"PASS {direction}: response after FIN", flush=True)
        except (AssertionError, OSError) as exc:
            print(f"FAIL {direction}: response after FIN: {exc}", flush=True)
            failures.append(direction)
    if failures:
        raise SystemExit(1)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host")
    p.add_argument("--xray")
    p.add_argument("--sing-box")
    p.add_argument("--prototype", help="also test configured route policy and flow admission")
    p.add_argument("--after-fin", action="store_true", help="strict Xray half-close diagnostic")
    args = p.parse_args()
    if args.after_fin:
        if not args.xray:
            p.error("--after-fin requires --xray")
        diagnostic_after_fin(args.host, args.xray, xray, "Xray")
    elif args.xray or args.sing_box:
        if args.xray:
            interop(args.host, args.xray, xray, "Xray")
        if args.sing_box:
            interop(args.host, args.sing_box, sing_box, "sing-box")
            diagnostic_after_fin(args.host, args.sing_box, sing_box, "sing-box")
    else:
        standalone(args.host)
        chained(args.host)
        outbound_faults(args.host)
        if args.prototype:
            configured(args.prototype)


if __name__ == "__main__":
    main()
