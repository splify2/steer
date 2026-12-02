#!/usr/bin/env python3
"""Managed Full -> independent plain TCP Xray -> a framed, byte-checkable target."""
import argparse
import contextlib
import copy
import hashlib
import json
import os
import resource
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from managed_baseline import proc_stats
from prototype_hy2_outbound_test import closed_status, core_pid, peer_echo_sockets
from prototype_socks_outbound_test import original, outbound
from prototype_test import control, core, free_port
from prototype_vless_outbound_test import connect_via
from socks_loopback_test import Server, connect, exact
from vless_loopback_test import UUID
from vless_stream_xray_test import xray_process

OPTION = "--vless-outbound-tcp-flows"


class Target(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(45)
        with self.server.lock:
            self.server.accepted += 1
        # A zero frame closes the target without relying on Xray forwarding FIN.
        while size := int.from_bytes(exact(self.request, 2), "big"):
            self.request.sendall(exact(self.request, size)[::-1])


def exchange(socks, phase):
    frames = [hashlib.shake_256(f"{phase}:{i}".encode()).digest(32771) for i in range(len(socks))]
    for sock, frame in zip(socks, frames):
        sock.sendall(len(frame).to_bytes(2, "big") + frame)
    for sock, frame in zip(socks, frames):
        assert exact(sock, len(frame)) == frame[::-1], phase


def admit(stack, port, target):
    sock, bound = connect_via(port, target)
    stack.enter_context(sock)
    assert bound == b"\0" * 6
    # A SOCKS reply only confirms the VLESS header write. Complete admission
    # at the target, so its accept backlog is not the measured resource.
    sock.sendall(b"\0\x01?")
    assert exact(sock, 1) == b"?"
    return sock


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
    tls = copy.deepcopy(doc)
    tls["outbounds"]["proxy"]["security"] = {"type": "tls", "server_name": "localhost", "verify": True}
    assert control(path, "VALIDATE", tls)[0] == control(path, "APPLY", tls, 1)[0] == 422
    for edit in (lambda d: d["routing"].update(default="direct"),
                 lambda d: d["routing"]["rules"].append(
                     {"name": "bypass", "match": {"inbound": ["via"]}, "outbound": "direct"}),
                 lambda d: d["outbounds"].update(another=outbound(1080)),
                 lambda d: d["inbounds"]["via"]["options"].update(udp_associate=True)):
        candidate = copy.deepcopy(doc)
        edit(candidate)
        # Same documents are valid in the unexpanded Full.
        assert control(path, "VALIDATE", candidate)[0] == (422 if n > 32 else 200)
        if n > 32:
            assert control(path, "APPLY", candidate, 1)[0] == 422
            assert control(path, "GET")[1]["revision"] == 1


def metrics(pid):
    sample = proc_stats(pid)
    status = Path(f"/proc/{pid}/status").read_text().splitlines()
    sample["hwm_kib"] = next(int(s.split()[1]) for s in status if s.startswith("VmHWM:"))
    return sample


def capacity(binary, peers, echo, n):
    doc, via, other = document(peers[0][0])
    target = echo.server_address[1]
    with echo.lock:
        initial_accepts = echo.accepted
    with tempfile.TemporaryDirectory() as tmp, core(binary, tmp, doc,
            extra_args=[OPTION, str(n)] if n > 32 else []) as path, contextlib.ExitStack() as stack:
        pid = core_pid(path)

        def state(clients, accepts, gen=1, retained=1, fd=None, new=0):
            deadline = time.monotonic() + 5
            while True:
                status_pid, st = closed_status(path)
                caps = st["capabilities"]
                assert status_pid == pid and st["runtimeReady"] and st["revision"] == st["generation"]
                assert caps["spec_v3_vless_tcp_outbound"] is True
                assert st["tcpClientLimit"] == st["vlessTcpStreamsPerOutbound"] == n
                if n > 32:
                    assert not any(caps.get(k) for k in ("spec_v3_hysteria2_tcp_outbound",
                                   "spec_v3_socks_tcp_outbound", "spec_v3_socks_udp_associate_loopback_ipv4"))
                    assert "hy2TcpFlowsPerOutbound" not in st
                # Count only established core-owned sockets to the actual Xray
                # port, never count the target's accepted fds as proxy sockets.
                sockets = tuple(peer_echo_sockets(pid, port) for port, _ in peers)
                onward = tuple(len(peer_echo_sockets(xpid, target)) for _, xpid in peers)
                assert not peer_echo_sockets(pid, target), "core bypassed Xray"
                snap = metrics(pid)
                with echo.lock:
                    seen = (st["activeClients"], st["generation"], st["retainedGenerations"],
                            tuple(map(len, sockets)), onward, echo.accepted - initial_accepts)
                counts = (clients - new, new)
                if seen == (clients, gen, retained, counts, counts, accepts) and (fd is None or snap["fd"] == fd):
                    return sockets, snap
                assert time.monotonic() < deadline, (seen, snap, clients, accepts, gen, retained, fd)
                time.sleep(.02)

        restrictions(path, doc, n)
        _, idle = state(0, 0)
        held = [admit(stack, via, target) for _ in range(n)]
        exchange(held, "initial")
        sockets, at_n = state(n, n, fd=idle["fd"] + 2*n)
        no_slot(via)
        assert state(n, n)[0] == sockets
        finish(held.pop(n // 2))
        remaining, _ = state(n - 1, n)
        assert remaining[0] < sockets[0]
        held.append(admit(stack, via, target))
        exchange(held, "refilled")
        before = state(n, n + 1)[0]
        assert remaining[0] < before[0]

        # Change both the route and the independent Xray process. An old
        # connection must not be reconstructed on the replacement route.
        revised = copy.deepcopy(doc)
        revised["outbounds"]["replacement"] = revised["outbounds"].pop("proxy")
        revised["outbounds"]["replacement"]["endpoint"]["port"] = peers[1][0]
        revised["routing"]["default"] = "replacement"
        revised["routing"]["rules"] = [{"name": "stop-old", "match": {"inbound": ["via"]}, "outbound": "deny"}]
        # Fail after preparing the replacement registry: the target already
        # owns this port. Neither the published route nor its FD budget moves.
        conflict = copy.deepcopy(revised)
        conflict["inbounds"]["busy"] = copy.deepcopy(revised["inbounds"]["via"])
        conflict["inbounds"]["busy"]["listen"]["port"] = target
        assert control(path, "VALIDATE", conflict)[0] == 200
        assert control(path, "APPLY", conflict, 1)[0] == 422
        assert state(n, n + 1, fd=at_n["fd"])[0] == before
        code, reply = control(path, "APPLY", revised, 1)
        assert code == 200 and reply["revision"] == 2
        exchange(held, "after-apply")
        same, pinned = state(n, n + 1, gen=2, retained=2)
        assert same == before
        no_slot(other)
        old = held.pop()
        finish(*held)
        survivor, _ = state(1, n + 1, gen=2, retained=2)
        denied, _ = connect_via(via, target, expected=2)
        denied.close()
        new = [admit(stack, other, target) for _ in range(n - 1)]
        exchange([old, *new], "mixed-generations")
        no_slot(other)
        pair, mixed = state(n, 2*n, gen=2, retained=2, new=n - 1)
        assert pair[0] == survivor[0]
        finish(old)
        state(n - 1, 2*n, gen=2, new=n - 1)
        new.append(admit(stack, other, target))
        exchange(new, "only-generation-two")
        state(n, 2*n + 1, gen=2, fd=at_n["fd"], new=n)
        finish(*new)
        _, release = state(0, 2*n + 1, gen=2, fd=idle["fd"])
        # A dead selected peer must not fall through to the declared direct.
        with socket.socket() as offline:
            offline.bind(("127.0.0.1", 0))
            revised["outbounds"]["replacement"]["endpoint"]["port"] = offline.getsockname()[1]
            assert control(path, "APPLY", revised, 2)[0] == 200
            denied, _ = connect_via(other, target, expected=5)
            denied.close()
            state(0, 2*n + 1, gen=3, fd=idle["fd"])
        print(json.dumps(dict(n=n, idle=idle, at_n=at_n, pinned=pinned, mixed=mixed, release=release,
                              target_accepts=2*n + 1)), flush=True)


@contextlib.contextmanager
def soft_nofile(value):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (value, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def dense_generations(binary, peer, echo):
    # Worst binding fan-out: each flow pins its entire generation, including
    # the 15 unused named backends. Saturate slots under the startup minimum.
    port, xpid = peer
    doc, via, _ = document(port)
    proxy = doc["outbounds"]["proxy"]
    names = [f"peer{i}" for i in range(16)]
    doc["outbounds"] = dict.fromkeys(names, proxy)
    doc["routing"]["default"] = names[0]
    target = echo.server_address[1]
    with tempfile.TemporaryDirectory() as tmp, core(binary, tmp, doc, extra_args=[OPTION, "96"]) as path, \
            contextlib.ExitStack() as stack:
        pid = core_pid(path)
        limits = Path(f"/proc/{pid}/limits").read_text().splitlines()
        assert next(row.split()[3] for row in limits if row.startswith("Max open files")) == "576"

        def settled(clients, gen, retained, fd=None):
            end = time.monotonic() + 5
            while True:
                _, st = closed_status(path)
                snap = metrics(pid)
                seen = st["activeClients"], st["generation"], st["retainedGenerations"]
                if seen == (clients, gen, retained) and (fd is None or fd == snap["fd"]):
                    return snap
                assert time.monotonic() < end, (seen, snap, clients, gen, retained, fd)
                time.sleep(.02)

        idle = settled(0, 1, 1)
        held = []
        for gen in range(1, 9):
            if gen != 1:
                doc["routing"]["default"] = names[gen - 1]
                assert control(path, "APPLY", doc, gen - 1)[0] == 200
            for _ in range(96 - len(held) if gen == 8 else 1):
                held.append(admit(stack, via, target))
        exchange(held, "all-generations")
        peak = settled(96, 8, 8)
        assert idle["fd"] + 2*96 < peak["fd"] < 576, peak
        assert len(peer_echo_sockets(pid, port)) == len(peer_echo_sockets(xpid, target)) == 96
        assert not peer_echo_sockets(pid, target)
        no_slot(via)
        doc["routing"]["default"] = names[8]
        assert control(path, "VALIDATE", doc)[0] == 200
        assert control(path, "APPLY", doc, 8)[0] == 503
        assert control(path, "GET")[1]["revision"] == 8
        settled(96, 8, 8, peak["fd"])
        exchange(held, "ninth-rejected")
        finish(held.pop(0))
        settled(95, 8, 7)
        assert control(path, "APPLY", doc, 8)[0] == 200
        settled(95, 9, 8)
        exchange(held, "oldest-released")
        finish(*held)
        release = settled(0, 9, 1, idle["fd"])
        print(json.dumps(dict(profile=96, bindings=16, generations=8, nofile=576,
                              idle=idle, pinned=peak, release=release, ninth=503)), flush=True)


def startup(full, nano, tmp, baseline):
    cfg = Path(tmp) / "config.json"
    cfg.write_text(json.dumps(document(12345)[0]))
    cases = [(full, [OPTION]), (full, [OPTION, "49"]), (full, [OPTION, "64"])]
    if baseline:
        cases.append((full, [OPTION, "96"]))
    for value in ("48",) if baseline else ("48", "96"):
        opts = [OPTION, value]
        cases.extend(((nano, opts), (full, opts * 2)))
        for conflict in (["--direct-tcp-clients", "100"], ["--hy2-outbound-tcp-flows", "24"],
                         ["--allow-wg-stream-netns"], ["--validate-wg-inbound-netns"],
                         ["--experimental-wg-inbound-netns"]):
            cases.extend(((full, opts + conflict), (full, conflict + opts)))
    args = ["--config", str(cfg), "--control", tmp + "/ctl"]
    for binary, flags in cases:
        r = subprocess.run([binary, *args, *flags], capture_output=True, timeout=5)
        assert r.returncode == 2 and not r.stdout, (binary, flags, r)
    for value, need in ([(48, 224)] if baseline else [(48, 224), (96, 576)]):
        with soft_nofile(need - 1):
            r = subprocess.run([full, *args, OPTION, str(value)], capture_output=True, timeout=5)
        assert r.returncode == 2 and not r.stdout and f"NOFILE >= {need}".encode() in r.stderr
    if not baseline:
        bypass = document(12345)[0]
        bypass["routing"]["default"] = "direct"
        cfg.write_text(json.dumps(bypass))
        r = subprocess.run([full, *args, OPTION, "96"], capture_output=True, timeout=5,
                           env=dict(os.environ, STEER_TEST_UUID=UUID))
        assert r.returncode == 1 and not r.stdout and not Path(args[3]).exists(), r
    print(json.dumps(dict(startup="PASS", baseline=baseline, full_rejects_96=baseline)), flush=True)


def main():
    p = argparse.ArgumentParser()
    for name in ("core", "nano", "xray"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--baseline", action="store_true", help="unmodified Full: 32/48 work, 96 must be rejected")
    args = p.parse_args()
    assert socket.if_nameindex() == [(1, "lo")], "run in an isolated loopback netns"
    with tempfile.TemporaryDirectory() as tmp:
        startup(args.core, args.nano, tmp, args.baseline)
    with xray_process(args.xray, UUID) as first, xray_process(args.xray, UUID) as second, \
            Server(("127.0.0.1", 0), Target) as echo:
        assert first[0] != second[0] and first[1] != second[1]
        echo.lock, echo.accepted = threading.Lock(), 0
        worker = threading.Thread(target=echo.serve_forever)
        worker.start()
        try:
            for n in (32, 48):
                capacity(args.core, (first, second), echo, n)
            if not args.baseline:
                with soft_nofile(576):
                    capacity(args.core, (first, second), echo, 96)
                    dense_generations(args.core, first, echo)
        finally:
            echo.shutdown()
            worker.join()


if __name__ == "__main__":
    main()
