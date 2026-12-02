#!/usr/bin/env python3
"""Managed Full -> independent plain TCP Xray -> a framed, byte-checkable target."""
import argparse
import contextlib
import copy
import hashlib
import json
import resource
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from managed_baseline import proc_stats
from prototype_hy2_outbound_test import core_pid, peer_echo_sockets
from prototype_socks_outbound_test import original, outbound
from prototype_test import control, core, free_port
from prototype_vless_outbound_test import connect_via
from socks_loopback_test import Server, connect, exact
from vless_loopback_test import UUID
from vless_stream_xray_test import xray_inbound

OPTION = "--vless-outbound-tcp-flows"


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(20)
        with self.server.lock:
            self.server.accepted += 1
        # A zero frame closes the target without relying on Xray forwarding FIN.
        while size := int.from_bytes(exact(self.request, 2), "big"):
            self.request.sendall(exact(self.request, size)[::-1])


def exchange(socks, phase):
    frames = [hashlib.shake_256(f"{phase}:{i}".encode()).digest(5003) for i in range(len(socks))]
    for sock, frame in zip(socks, frames):
        sock.sendall(len(frame).to_bytes(2, "big") + frame)
    for sock, frame in zip(socks, frames):
        assert exact(sock, len(frame)) == frame[::-1], phase


def finish(*socks):
    # Signal the whole group before awaiting any peer's EOF. Otherwise Xray's
    # post-FIN wait times accumulate while unrelated survivors sit idle.
    for sock in socks:
        sock.sendall(b"\0\0")
        sock.shutdown(socket.SHUT_WR)
    for sock in socks:
        assert sock.recv(1) == b"", "target did not close after its last frame"
        sock.close()


def no_slot(port):
    # TCP connect alone is not admission. Only a clean EOF or reset *before*
    # any SOCKS reply counts, not a timeout or a later failed CONNECT.
    with connect(port) as sock:
        try:
            sock.sendall(b"\x05\x01\x00")
            assert sock.recv(1) == b"", "N+1 received SOCKS greeting"
        except ConnectionResetError:
            pass


def document(peer):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        via, other = reserve.getsockname()[1], free_port()
    doc = original(via, other)
    doc["secrets"] = {"id": {"source": "env", "kind": "uuid", "name": "STEER_TEST_UUID"}}
    doc["outbounds"]["proxy"] = {"plugin": "vless:bundle", "options": {"uuid": {"secret": "id"}},
                                 "endpoint": {"address": "127.0.0.1", "port": peer}}
    doc["routing"] = {"default": "proxy", "rules": []}
    return doc, via, other


def restrictions(path, doc, n):
    for edit in (lambda d: d["routing"].update(default="direct"),
                 lambda d: d["routing"]["rules"].append(
                     {"name": "bypass", "match": {"inbound": ["via"]}, "outbound": "direct"}),
                 lambda d: d["outbounds"].update(another=outbound(1080)),
                 lambda d: d["inbounds"]["via"]["options"].update(udp_associate=True)):
        candidate = copy.deepcopy(doc)
        edit(candidate)
        # Same documents are valid in the unexpanded Full.
        assert control(path, "VALIDATE", candidate)[0] == (422 if n == 48 else 200)
        if n == 48:
            assert control(path, "APPLY", candidate, 1)[0] == 422
            assert control(path, "GET")[1]["revision"] == 1


def capacity(binary, peer, echo, n):
    doc, via, other = document(peer)
    target = echo.server_address[1]
    with echo.lock:
        initial_accepts = echo.accepted
    with tempfile.TemporaryDirectory() as tmp, core(binary, tmp, doc,
            extra_args=[OPTION, "48"] if n == 48 else []) as path, contextlib.ExitStack() as stack:
        pid = core_pid(path)

        def state(clients, accepts, gen=1, retained=1, fd=None):
            deadline = time.monotonic() + 5
            while True:
                code, st = control(path, "STATUS")
                caps = st["capabilities"]
                assert code == 200 and caps["spec_v3_vless_tcp_outbound"] is True
                assert st["tcpClientLimit"] == st["vlessTcpStreamsPerOutbound"] == n
                if n == 48:
                    assert not any(caps.get(k) for k in ("spec_v3_hysteria2_tcp_outbound",
                                   "spec_v3_socks_tcp_outbound", "spec_v3_socks_udp_associate_loopback_ipv4"))
                    assert "hy2TcpFlowsPerOutbound" not in st
                # Count only established core-owned sockets to the actual Xray
                # port, never count the target's accepted fds as proxy sockets.
                sockets = peer_echo_sockets(pid, peer)
                assert not peer_echo_sockets(pid, target), "core bypassed Xray"
                snap = proc_stats(pid)
                with echo.lock:
                    seen = (st["activeClients"], st["generation"], st["retainedGenerations"],
                            len(sockets), echo.accepted - initial_accepts)
                if seen == (clients, gen, retained, clients, accepts) and (fd is None or snap["fd"] == fd):
                    return sockets, snap
                assert time.monotonic() < deadline, (seen, snap, clients, accepts, gen, retained, fd)
                time.sleep(.02)

        def admit(port):
            sock, bound = connect_via(port, target)
            stack.enter_context(sock)
            assert bound == b"\0" * 6
            return sock

        restrictions(path, doc, n)
        _, idle = state(0, 0)
        held = [admit(via) for _ in range(n)]
        exchange(held, "initial")
        sockets, at_n = state(n, n, fd=idle["fd"] + 2*n)
        no_slot(via)
        assert state(n, n)[0] == sockets
        finish(held.pop(n // 2))
        remaining, _ = state(n - 1, n)
        assert remaining < sockets
        held.append(admit(via))
        exchange(held, "refilled")
        assert remaining < state(n, n + 1)[0]

        # Same backend, changed policy. Old streams must retain their route;
        # new connects on 'via' must be denied, 'other' still selects Xray.
        revised = copy.deepcopy(doc)
        revised["routing"]["rules"] = [{"name": "stop-old", "match": {"inbound": ["via"]}, "outbound": "deny"}]
        code, reply = control(path, "APPLY", revised, 1)
        assert code == 200 and reply["revision"] == 2
        exchange(held, "after-apply")
        _, pinned = state(n, n + 1, gen=2, retained=2)
        old = held.pop()
        finish(*held)
        state(1, n + 1, gen=2, retained=2)
        denied, _ = connect_via(via, target, expected=2)
        denied.close()
        new = [admit(other) for _ in range(n - 1)]
        exchange([old, *new], "mixed-generations")
        no_slot(other)
        state(n, 2*n, gen=2, retained=2)
        finish(old)
        state(n - 1, 2*n, gen=2)
        new.append(admit(other))
        exchange(new, "only-generation-two")
        state(n, 2*n + 1, gen=2, fd=at_n["fd"])
        finish(*new)
        _, release = state(0, 2*n + 1, gen=2, fd=idle["fd"])
        print(json.dumps(dict(n=n, idle=idle, at_n=at_n, pinned=pinned, release=release,
                              target_accepts=2*n + 1)), flush=True)


def startup(full, nano, tmp):
    cfg = Path(tmp) / "config.json"
    cfg.write_text(json.dumps(document(12345)[0]))
    opts = [OPTION, "48"]
    cases = [(nano, opts), (full, [OPTION]), (full, [OPTION, "49"]), (full, opts * 2)]
    for conflict in (["--direct-tcp-clients", "100"], ["--hy2-outbound-tcp-flows", "24"],
                     ["--allow-wg-stream-netns"], ["--validate-wg-inbound-netns"],
                     ["--experimental-wg-inbound-netns"]):
        cases.extend(((full, opts + conflict), (full, conflict + opts)))
    args = ["--config", str(cfg), "--control", tmp + "/ctl"]
    for binary, flags in cases:
        r = subprocess.run([binary, *args, *flags], capture_output=True, timeout=5)
        assert r.returncode == 2 and not r.stdout, (binary, flags, r)
    r = subprocess.run([full, *args, *opts], capture_output=True, timeout=5,
                       preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (223, 223)))
    assert r.returncode == 2 and b"NOFILE >= 224" in r.stderr


def main():
    p = argparse.ArgumentParser()
    for name in ("core", "nano", "xray"):
        p.add_argument("--" + name, required=True)
    args = p.parse_args()
    assert socket.if_nameindex() == [(1, "lo")], "run in an isolated loopback netns"
    with tempfile.TemporaryDirectory() as tmp:
        startup(args.core, args.nano, tmp)
    with xray_inbound(args.xray, UUID) as peer, Server(("127.0.0.1", 0), Target) as echo:
        echo.lock, echo.accepted = threading.Lock(), 0
        worker = threading.Thread(target=echo.serve_forever)
        worker.start()
        try:
            for n in (32, 48):
                capacity(args.core, peer, echo, n)
        finally:
            echo.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
