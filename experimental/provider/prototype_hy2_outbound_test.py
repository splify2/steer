#!/usr/bin/env python3
"""Optional managed HY2 TCP: a SOCKS ingress and upstream Hysteria2 on loopback."""
import argparse
import contextlib
import copy
import json
import os
from pathlib import Path
import select
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time

from hy2_tcp_client_test import certificate, Echo
from hy2_adapter_test import line
from hy2_udp_client_test import owned_udp
from managed_baseline import proc_stats
from prototype_prepare_fault_test import receive, start_request
from prototype_socks_outbound_test import original
from prototype_test import control, core, free_port, roundtrip
from socks_loopback_test import connect, exact, greeting, request, response
from vless_loopback_test import UUID


@contextlib.contextmanager
def peer(binary, crt, key, target, env):
    process = subprocess.Popen([binary, crt, key, str(target)], env=dict(os.environ, **env),
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([process.stdout], [], [], 5)[0], "Hysteria server readiness"
        port = process.stdout.readline().strip()
        assert port.isdecimal(), "Hysteria server exited before readiness"
        yield int(port), process.pid
        assert process.poll() is None
    finally:
        process.terminate()
        process.communicate(timeout=5)


@contextlib.contextmanager
def cli_peer(binary, crt, key, env, *, udp=False):
    """The upstream CLI takes a config; unlike the Go lab peer it does not print a port."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = crt.parent / f"capacity-server-{port}.yaml"
    config.write_text(f"listen: 127.0.0.1:{port}\ntls:\n  cert: {crt}\n  key: {key}\n"
                      f"auth:\n  type: password\n  password: {env['STEER_LAB_HY2_TOKEN']}\n"
                      f"disableUDP: {str(not udp).lower()}\n")
    process = subprocess.Popen([binary, "--disable-update-check", "-c", str(config), "server"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 5
        while not owned_udp(process.pid, port):
            assert process.poll() is None and time.monotonic() < until, "upstream CLI not listening"
            time.sleep(.02)
        yield port, process.pid
        assert process.poll() is None, "upstream CLI exited during capacity test"
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


@contextlib.contextmanager
def flow(port, target, code=0, domain=None):
    with connect(port) as sock:
        greeting(sock)
        if domain is None:
            sock.sendall(request(target))
        else:
            name = domain.encode("ascii")
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + target.to_bytes(2, "big"))
        reply = response(sock)
        assert reply == code, f"SOCKS CONNECT reply {reply}, expected {code}"
        yield sock


def count(echo):
    with echo.lock:
        return echo.accepted


def peer_echo_sockets(pid, target):
    """Established connections *from the oracle*, not the echo server's accepted fds."""
    proc = Path(f"/proc/{pid}")
    sockets = set()
    for fd in (proc / "fd").iterdir():
        try:
            sockets.add(os.readlink(fd))
        except FileNotFoundError:  # an unrelated fd may close during enumeration
            pass
    connections = set()
    for table in ("tcp", "tcp6"):
        for row in (proc / "net" / table).read_text().splitlines()[1:]:
            fields = row.split()
            if (fields[3] == "01" and int(fields[2].split(":")[1], 16) == target
                    and f"socket:[{fields[9]}]" in sockets):
                connections.add(fields[9])
    return connections


def closed_status(path):
    """Wait for the server to close the sampling connection before counting its fds."""
    with socket.socket(socket.AF_UNIX) as ctl:
        ctl.settimeout(3)
        ctl.connect(str(path))
        pid, _, _ = struct.unpack("3i", ctl.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        ctl.sendall(b"STATUS\n")
        data = bytearray()
        while chunk := ctl.recv(8192):
            data.extend(chunk)
            assert len(data) <= 1024 * 1024
        header, body = data.split(b"\n", 1)
        assert header == b"OK " + str(len(body)).encode(), header
        return pid, json.loads(body)


def core_pid(path):
    return closed_status(path)[0]


def rejected(socks, target, total):
    if total < 32:  # per-outbound limit; the frontend can still accept the greeting
        with flow(socks, target, code=1):
            return
    with connect(socks) as sock:
        try:
            sock.sendall(b"\x05\x01\x00")
            assert sock.recv(1) == b"", "full relay admitted a greeting"
        except ConnectionResetError:
            pass


def capacity(path, socks, echo, oracle_pid, n):
    target = echo.server_address[1]
    pid = core_pid(path)

    def settled(clients, accepted, fd=None):
        until = time.monotonic() + 5
        while True:
            status_pid, status = closed_status(path)
            assert status_pid == pid and status["capabilities"]["spec_v3_hysteria2_tcp_outbound"]
            assert status["tcpClientLimit"] == 32
            limit = status.get("hy2TcpFlowsPerOutbound")
            assert type(limit) is int and limit == n, f"STATUS.hy2TcpFlowsPerOutbound: {limit!r}, expected {n}"
            assert status["generation"] == status["retainedGenerations"] == 1
            sockets = peer_echo_sockets(oracle_pid, target)
            stats = proc_stats(pid)
            observed = status["activeClients"], len(sockets), count(echo)
            if observed == (clients, clients, accepted) and (fd is None or stats["fd"] == fd):
                return sockets, dict(stats, flows=clients)
            assert time.monotonic() < until, (clients, accepted, fd, observed, stats)
            time.sleep(.02)

    def finish(sock):
        sock.shutdown(socket.SHUT_WR)
        assert sock.recv(1) == b"", "expected EOF after final echo"
        sock.close()

    start = time.monotonic()
    _, idle = settled(0, 0)
    with contextlib.ExitStack() as stack:
        def admitted(i):
            sock = stack.enter_context(flow(socks, target))
            roundtrip(sock, f"admitted:{i}".encode())
            return sock

        held = [admitted(i) for i in range(n)]
        original_sockets, peak = settled(n, n)
        assert peak["fd"] > idle["fd"]
        rejected(socks, target, n)
        sockets, _ = settled(n, n)
        assert sockets == original_sockets, "rejection disturbed an admitted flow"

        finish(held.pop(n // 2))
        survivors, _ = settled(n - 1, n)
        assert survivors < original_sockets
        new = admitted(n)
        for i, sock in enumerate(held):
            roundtrip(sock, f"survivor:{i}".encode())
        roundtrip(new, b"replacement")
        sockets, _ = settled(n, n + 1)
        assert survivors < sockets, "replacement displaced an old connection"
        for sock in [*held, new]:
            finish(sock)
    _, release = settled(0, n + 1, fd=idle["fd"])
    return {"idle": idle, "peak": peak, "release": release, "echo_accepts": n + 1,
            "rejected": 1, "survivors": n - 1, "elapsed_ms": round((time.monotonic() - start) * 1000, 1)}


def apply(path, doc, rev):
    code, body = control(path, "APPLY", doc, rev)
    assert code == 200 and body["revision"] == rev + 1, (code, body)
    return rev + 1


def capacity_after_apply(path, socks, echo, oracle_pid, doc, n, idle_fd):
    """Apply at saturation, change the route, then reclaim slots without moving old TCP."""
    pid, target = core_pid(path), echo.server_address[1]
    accepted = count(echo)
    other = doc["inbounds"]["direct"]["listen"]["port"]
    revised = copy.deepcopy(doc)
    revised["routing"] = {"default": "deny", "rules": [
        {"name": "new-hy2", "match": {"inbound": ["direct"]}, "outbound": "hy"}]}

    def wait_state(live, generations):
        end = time.monotonic() + 5
        while True:
            status_pid, st = closed_status(path)
            assert status_pid == pid and st["generation"] == 2 and st["hy2TcpFlowsPerOutbound"] == n
            assert st["tcpClientLimit"] == 32
            seen = (st["activeClients"], st["retainedGenerations"], len(peer_echo_sockets(oracle_pid, target)))
            stats = proc_stats(pid)
            if seen == (live, generations, live) and (live or stats["fd"] == idle_fd):
                return stats
            assert time.monotonic() < end, (seen, live, generations, proc_stats(pid))
            time.sleep(.02)

    with contextlib.ExitStack() as peers:
        with contextlib.ExitStack() as previous:
            held = [previous.enter_context(flow(socks, target)) for _ in range(n)]
            for i, old in enumerate(held):
                roundtrip(old, f"before apply:{i}".encode())
            identities = peer_echo_sockets(oracle_pid, target)
            assert len(identities) == n
            apply(path, revised, 1)
            pinned = wait_state(n, 2)
            for i, old in enumerate(held):
                roundtrip(old, f"old route after apply:{i}".encode())
            assert peer_echo_sockets(oracle_pid, target) == identities
            if n == 32:
                rejected(other, target, n)
            for old in held[1:]:
                old.shutdown(socket.SHUT_WR)
                assert old.recv(1) == b""
                old.close()
            wait_state(1, 2)
            with flow(socks, target, code=2):
                pass  # new connection on the original listener is blocked by revision 2
            room = min(n, 31)  # old + new share 32 frontend slots
            new = [peers.enter_context(flow(other, target)) for _ in range(room)]
            wait_state(room + 1, 2)
            before = peer_echo_sockets(oracle_pid, target)
            rejected(other, target, room + 1)
            assert count(echo) == accepted + n + room
            assert peer_echo_sockets(oracle_pid, target) == before
            roundtrip(held[0], b"after new generation is full")
            held[0].shutdown(socket.SHUT_WR)
            assert held[0].recv(1) == b""
        wait_state(room, 1)
        if room < n:
            new.append(peers.enter_context(flow(other, target)))
            wait_state(n, 1)
        for i, sock in enumerate(new):
            roundtrip(sock, f"new generation:{i}".encode())
    wait_state(0, 1)
    assert count(echo) == accepted + 2*n
    return {"old_survivors": n, "new_while_one_old": room, "new_flows": n,
            "pinned": pinned, "release_fd": idle_fd}


@contextlib.contextmanager
def ca_gate(binary, directory, staged, env):
    """Pause this process at the first read of an already-open outbound CA file."""
    arm, config, path = (directory / name for name in ("arm", "config.json", "core.sock"))
    config.write_text(json.dumps(staged), encoding="utf-8")
    notify_r, notify_w = os.pipe()
    release_r, release_w = os.pipe()
    process = None
    try:
        fault_env = dict(os.environ, **env, STEER_TEST_UUID=UUID,
                         STEER_TEST_TLS_READ_PATH=env["STEER_TEST_HY2_CA"],
                         STEER_TEST_TLS_READ_ARM=str(arm), STEER_TEST_TLS_READ_NOTIFY=str(notify_w),
                         STEER_TEST_TLS_READ_RELEASE=str(release_r))
        process = subprocess.Popen([binary, "--config", str(config), "--control", str(path)],
                                   env=fault_env, pass_fds=(notify_w, release_r),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert line(process).startswith("READY ")
        yield path, arm, notify_r, release_w, process.pid
    finally:
        if process:
            os.write(release_w, b"g")
            process.terminate()
            out, err = process.communicate(timeout=8)
            assert process.returncode == 0 and not out and not err, (process.returncode, err)
        for fd in (notify_r, notify_w, release_r, release_w):
            os.close(fd)


def blocked_ca(binary, directory, staged, rotated, env, target, socks):
    with ca_gate(binary, directory, staged, env) as (path, arm, notify_r, release_w, _):
        with flow(socks, target) as held:
            arm.write_bytes(b"1")
            with start_request(path, "APPLY", rotated, 1) as pending:
                assert select.select([notify_r], [], [], 3)[0], "outbound CA was not read"
                assert os.read(notify_r, 1) == b"1"
                assert control(path, "STATUS")[1]["generation"] == 1
                assert control(path, "GET")[1]["revision"] == 1
                assert control(path, "VALIDATE", staged)[0] == 503
                roundtrip(held, b"owner-serving-during-blocked-ca")
                with flow(socks, target) as fresh:
                    roundtrip(fresh, b"active-context-pinned")
                os.write(release_w, b"g")
                assert receive(pending)[1]["revision"] == 2


def run(args, echo, directory):
    ca, other, crt, key = certificate(directory)
    broken = directory / "broken.pem"
    broken.write_text("not a CA", encoding="ascii")
    env = {"STEER_LAB_HY2_TOKEN": "managed-fixture-correct",
           "STEER_TEST_HY2_BAD_AUTH": "managed-fixture-incorrect",
           "STEER_TEST_HY2_CA": str(ca), "STEER_TEST_HY2_OTHER_CA": str(other),
           "STEER_TEST_HY2_BROKEN_CA": str(broken)}
    target = echo.server_address[1]
    with contextlib.ExitStack() as peers:
        upstream, oracle_pid = peers.enter_context(cli_peer(args.hysteria_cli, crt, key, env)
            if args.hysteria_cli else peer(args.server, crt, key, target, env))
        socks, direct = free_port(), free_port()
        base = original(socks, direct)
        staged = copy.deepcopy(base)
        staged["secrets"] = {
            "hy-password": {"source": "env", "kind": "password", "name": "STEER_LAB_HY2_TOKEN"},
            "hy-roots": {"source": "env", "kind": "certificate", "name": "STEER_TEST_HY2_CA"},
            "vl-id": {"source": "env", "kind": "uuid", "name": "STEER_TEST_UUID"},
        }
        # These entries take real table slots but no routes. If the HY2 index
        # accidentally selects one, it cannot speak to the QUIC oracle.
        staged["outbounds"]["sock-unused"] = {"plugin": "socks:bundle", "options": {},
                                               "endpoint": {"address": "127.0.0.1", "port": upstream}}
        staged["outbounds"]["vless-unused"] = {"plugin": "vless:bundle", "options": {"uuid": {"secret": "vl-id"}},
                                                "endpoint": {"address": "127.0.0.1", "port": upstream}}
        staged["outbounds"]["hy"] = {
            "plugin": "hysteria2:bundle", "flow": ["stream"],
            "transport": {"type": "quic"},
            "security": {"type": "tls", "server_name": "localhost", "verify": True},
            "options": {"password": {"secret": "hy-password"}, "ca_bundle": {"secret": "hy-roots"}},
            "endpoint": {"address": "127.0.0.1", "port": upstream},
        }
        staged["routing"]["rules"].append({"name": "via-hy2", "match": {"inbound": ["via"]},
                                            "outbound": "hy"})
        if args.capacity:
            extra = ("--hy2-outbound-tcp-flows", str(args.capacity)) if args.capacity != 16 else ()
            with core(args.core, directory, staged, extra_env=env, extra_args=extra) as path:
                result = capacity(path, socks, echo, oracle_pid, args.capacity)
                if args.capacity > 16:
                    result["after_apply"] = capacity_after_apply(
                        path, socks, echo, oracle_pid, staged, args.capacity, result["idle"]["fd"])
                return result
        replacement, _ = peers.enter_context(peer(args.server, crt, key, target, env))
        rotated = copy.deepcopy(staged)
        rotated["outbounds"]["hy"]["endpoint"]["port"] = replacement
        rotated["outbounds"]["hy"]["security"]["server_name"] = "127.0.0.1"
        state = directory / "state"
        state.mkdir(mode=0o700)
        if args.minimal:
            with core(args.minimal, directory, base) as path:
                caps = control(path, "STATUS")[1]["capabilities"]
                assert "spec_v3_hysteria2_tcp_outbound" not in caps
                assert "spec_v3_hysteria2_stream_only_inbound" not in caps
                assert control(path, "VALIDATE", staged)[0] == 422

        with core(args.core, directory, base, state_directory=state, extra_env=env) as path:
            caps = control(path, "STATUS")[1]["capabilities"]
            assert caps["spec_v3_hysteria2_tcp_outbound"] is True
            assert caps["spec_v3_hysteria2_stream_only_inbound"] is True
            for edit in (
                lambda d, h: h.update(flow=["stream", "datagram"]),
                lambda d, h: h["options"].update(password="literal"),
                lambda d, h: h["options"].pop("ca_bundle"),
                lambda d, h: h["security"].update(verify=False),
                lambda d, h: h["security"].update(verify="true"),
                lambda d, h: h["security"].pop("server_name"),
                lambda d, h: h["security"].update(server_name="bad/name"),
                lambda d, h: h["endpoint"].update(address="localhost"),
                lambda d, h: d["secrets"]["hy-password"].update(name="STEER_TEST_HY2_PASSWORD_ABSENT"),
                lambda d, h: d["secrets"]["hy-roots"].update(kind="password"),
                lambda d, h: d["secrets"]["hy-roots"].update(name="STEER_TEST_HY2_BROKEN_CA"),
            ):
                invalid = copy.deepcopy(staged)
                edit(invalid, invalid["outbounds"]["hy"])
                assert control(path, "VALIDATE", invalid)[0] == 422
                assert control(path, "APPLY", invalid, 1)[0] == 422
            assert control(path, "VALIDATE", staged)[0] == 200
            assert control(path, "GET")[1]["revision"] == 1
            assert count(echo) == 0, "validation reached the peer target"
            with flow(socks, target, 2):
                pass
            rev = apply(path, staged, 1)
            assert control(path, "APPLY", rotated, 1)[0] == 409
            with flow(socks, target, domain="target.test") as old, connect(socks) as no_open:
                greeting(no_open)  # pin the old ingress, but do not admit an outbound yet
                # Exercise QUIC send and receive credit through the SDK adapter.
                payload = bytes(range(256)) * 2048
                writer = threading.Thread(target=old.sendall, args=(payload,))
                writer.start()
                assert exact(old, len(payload)) == payload
                writer.join(timeout=5)
                assert not writer.is_alive()
                rev = apply(path, rotated, rev)
                no_open.sendall(request(target))
                assert response(no_open) == 2
                roundtrip(old, b"previous-generation")
                with flow(socks, target) as current:
                    roundtrip(current, b"new-generation")
                    current.shutdown(socket.SHUT_WR)
                    assert current.recv(1) == b""
                # Continued traffic distinguishes a fixed drain from idle expiry.
                end = time.monotonic() + args.drain_wait
                while True:
                    assert time.monotonic() < end, "retired stream was not reclaimed"
                    try:
                        old.sendall(b"d")
                        if old.recv(1) == b"":
                            break
                    except (ConnectionResetError, BrokenPipeError):
                        break
                    time.sleep(.1)
            end = time.monotonic() + 5
            while control(path, "STATUS")[1]["retainedGenerations"] != 1:
                assert time.monotonic() < end, "generation leaked after drain"
                time.sleep(.02)
            for edit in (
                lambda d, h: h["security"].update(server_name="wrong.test"),
                lambda d, h: d["secrets"]["hy-roots"].update(name="STEER_TEST_HY2_OTHER_CA"),
                lambda d, h: d["secrets"]["hy-password"].update(name="STEER_TEST_HY2_BAD_AUTH"),
            ):
                denied = copy.deepcopy(rotated)
                edit(denied, denied["outbounds"]["hy"])
                assert control(path, "VALIDATE", denied)[0] == 200  # no network during validation
                rev = apply(path, denied, rev)
                before = count(echo)
                with flow(socks, target, 1):  # numeric target would succeed via direct
                    pass
                assert count(echo) == before, "upstream rejection fell back to direct"
                with flow(direct, target) as sock:
                    roundtrip(sock, b"unrelated-direct-still-live")
            rev = apply(path, rotated, rev)
            before = count(echo)
            with flow(socks, target, 1, domain="denied.test"):
                pass
            assert count(echo) == before
            persisted = (state / "config.json").read_text()
            assert env["STEER_LAB_HY2_TOKEN"] not in persisted and str(ca) not in persisted

        with core(args.core, directory, "not valid", state_directory=state,
                  expected_revision=rev, extra_env=env) as path:
            assert control(path, "GET")[1]["document"] == rotated
            with flow(socks, target, domain="target.test") as sock:
                roundtrip(sock, b"validated-durable-restart")
        if args.fault_core:
            blocked_ca(args.fault_core, directory, staged, rotated, env, target, socks)
        # If the committed roots are missing, bootstrap must fail instead of
        # restoring the valid but unrelated direct-only seed config.
        config = directory / "config.json"
        config.write_text(json.dumps(base), encoding="utf-8")
        ca.unlink()
        result = subprocess.run([args.core, "--config", str(config), "--control",
                                 str(directory / "core.sock"), "--state-dir", str(state)],
                                env=dict(os.environ, **env), capture_output=True, timeout=8)
        assert result.returncode != 0 and not result.stdout and not result.stderr
        assert not (directory / "core.sock").exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", required=True)
    upstream = parser.add_mutually_exclusive_group(required=True)
    upstream.add_argument("--server", help="Go lab server built from tests/hy2_outbound_oracle.go")
    upstream.add_argument("--hysteria-cli", help="independent upstream hysteria CLI (capacity only)")
    parser.add_argument("--capacity", nargs="?", const=16, type=int, choices=(16, 24, 32),
                        help="run the capacity regression (loopback netns): default 16, opt in to 24 or 32")
    parser.add_argument("--minimal", help="non-HY2 core or Nano binary")
    parser.add_argument("--fault-core", help="optional steer-prototype-hy2-fault with a CA read barrier")
    parser.add_argument("--drain-wait", type=float, default=35)
    args = parser.parse_args()
    if args.hysteria_cli and not args.capacity:
        parser.error("--hysteria-cli requires --capacity")
    if args.capacity and (not __debug__ or socket.if_nameindex() != [(1, "lo")]):
        parser.error("--capacity requires assertions enabled and a loopback-only netns")
    if args.capacity and (args.minimal or args.fault_core):
        parser.error("--minimal and --fault-core are smoke checks, not capacity checks")
    with tempfile.TemporaryDirectory(prefix="managed-hy2-out-", dir=None if args.capacity else "/tmp/opencode") as temp, \
            socketserver.ThreadingTCPServer(("127.0.0.1", 0), Echo) as echo:
        echo.lock = threading.Lock()
        echo.accepted = 0
        echo.daemon_threads = True
        thread = threading.Thread(target=echo.serve_forever, daemon=True)
        thread.start()
        try:
            result = run(args, echo, Path(temp))
        finally:
            echo.shutdown()
            thread.join(timeout=5)
    if args.capacity:
        print("PASS HY2 named TCP outbound capacity:", json.dumps(result, sort_keys=True))
    else:
        print("PASS HY2 managed outbound: validation, TCP, trust/name/auth, no fallback, drain, restart")
