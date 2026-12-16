#!/usr/bin/env python3
"""VLESS target degradation and dead-slot recovery in a private Linux namespace.

Usage: python3 tests/vless-pool-recovery-netns.py PACKAGE [baseline].
The legacy baseline only checks dead-slot recovery, not live-slot degradation.
"""
from collections import Counter
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time


def main(pkg, baseline):
    helper = pkg / "plugins/vless/bin/vless"
    if not helper.is_file() or not (pkg / "plugins/net1/lib/libs2p-net.so.1").is_file():
        sys.exit("expected a built VLESS/net1 package")
    if not inside:
        parent = [os.readlink(f"/proc/self/ns/{kind}") for kind in ("net", "mnt")]
        os.execvp("unshare", ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child",
                              "--mount-proc", "--propagation", "private", sys.executable, "-B",
                              str(Path(__file__).resolve()), "--inner", *parent, *args])
    if (os.getpid() != 1 or any(os.readlink(f"/proc/self/ns/{k}") == old
                               for k, old in zip(("net", "mnt"), sys.argv[2:4])) or
            [n for _, n in socket.if_nameindex()] != ["lo"]):
        sys.exit("refusing to run outside a fresh namespace")
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

    nodes = {"primary": "10.83.0.1", "spare": "10.83.0.2"}
    port = 11204
    targets = ("1.1.1.1", "8.8.8.8")
    phase = "initial"
    old_started = threading.Event()
    spare_header = threading.Event()
    allow_payload = threading.Event()
    finish = threading.Event()
    started = {}
    refused_targets = Counter()
    refused_vless = set()
    evidence = threading.Lock()

    class Peer(socketserver.BaseRequestHandler):
        def handle(self):
            sock = self.request
            sock.settimeout(4)
            try:
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    chunk = sock.recv(2048)
                    if not chunk or len(data) + len(chunk) > 4096:
                        return
                    data.extend(chunk)
                target = next((ip for ip in targets if f"Host: {ip}\r\n".encode() in data), None)
                if target is None:
                    return
                name = self.server.node
                current = phase
                if current == "targets-down":
                    sock.sendall(b"\x00\x00")  # Valid VLESS response, no bytes from the target.
                    with evidence:
                        refused_targets[name, target] += 1
                    return
                if current == "nodes-down":
                    # The peer itself no longer speaks VLESS; this is not a target EOF.
                    sock.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                    with evidence:
                        refused_vless.add(name)
                    return
                if current == "initial" and name != "primary":
                    return
                if current == "recover":
                    if name == "primary":
                        started.setdefault(name, time.monotonic())
                        old_started.set()
                        finish.wait(45)  # No response; the probe must respect its own deadline.
                        return
                    if not old_started.is_set():
                        return  # This is not a rescan of the previously dead slot.
                    sock.sendall(b"\x00\x00")
                    started.setdefault(name, time.monotonic())
                    spare_header.set()
                    if not allow_payload.wait(5):
                        return
                else:
                    sock.sendall(b"\x00\x00")
                sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nH")
            except OSError:
                pass  # The losing probe may already have timed out.

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name, addr in nodes.items():
            subprocess.run(["ip", "addr", "add", addr + "/32", "dev", "lo"], check=True)
            server = Server((addr, port), Peer)
            server.node = name
            threading.Thread(target=server.serve_forever, daemon=True).start()
        sub = work / "sub.txt"
        sub.write_text("".join(f"vless://00000000-0000-4000-8000-000000000001@{ip}:{port}"
                               f"?security=none&type=tcp#{name}\n" for name, ip in nodes.items()))
        conf = work / "conf.json"
        conf.write_text(json.dumps({
            "api": "1.5", "plugin": {"id": "vless", "version": "fixture"},
            "output": {"name": "vl", "kind": "tunnel:vless", "device": "vl",
                       "keys": {"subscription": str(sub), "nodes": [0, 1], "interval": 1, "active": 1},
                       "mark": "0x00100000", "mark_mask": "0x0ff00000", "table": 100,
                       "sock_mark": "0", "sock_mark_required": False, "ipv6": False, "tcp_port": 9480},
            "paths": {"plugin_state": tmp}}))
        log = work / "client.log"
        with log.open("w") as out:
            proc = subprocess.Popen([helper, "vless", "vl", "--conf", conf], stdout=out, stderr=out,
                                    env={**os.environ, "LD_LIBRARY_PATH": str(pkg), "STEER_TUN_THREADS": "1"})

        def state():
            if proc.poll() is not None:
                raise RuntimeError(f"helper exited with {proc.returncode}")
            try:
                return json.loads((work / "vl.status.json").read_text())
            except FileNotFoundError:
                return {}

        def wait_state(node, seconds):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                s = state()
                if node is None:
                    if s.get("up") is False and s.get("active") == [] and not s.get("health_pending"):
                        return
                elif s.get("up") is True and s.get("node") == node:
                    return
                time.sleep(.025)
            raise RuntimeError(f"did not reach {node!r}: {state()}")

        try:
            wait_state("primary", 12)
            if not baseline:
                phase = "targets-down"
                end = time.monotonic() + 12
                while True:
                    s = state()
                    if s.get("up") is not True or s.get("node") != "primary":
                        raise RuntimeError(f"lost an active node on target-only failure: {s}")
                    with evidence:
                        counts = dict(refused_targets)
                    if any(node == "spare" for node, _ in counts):
                        raise RuntimeError(f"looked for replacement on target-only failure: {counts}")
                    if (s.get("target_unconfirmed_slots") == 1
                            and all(counts.get(("primary", target), 0) >= 2 for target in targets)):
                        break
                    if time.monotonic() >= end:
                        raise RuntimeError(f"did not observe degradation on both targets: {counts}, {s}")
                    time.sleep(.025)
                print("PASS both targets unavailable: primary stays active, no standby probe", flush=True)
            phase = "nodes-down"
            wait_state(None, 30)
            with evidence:
                if refused_vless != set(nodes):
                    raise RuntimeError(f"confirmed down without exercising both node refusals: {refused_vless}")
            print("PASS confirmed down after both VLESS node refusals", flush=True)
            phase = "recover"
            if not old_started.wait(40) or not spare_header.wait(35 if baseline else 4):
                raise RuntimeError("standby did not start while recovering the dead slot")
            end = time.monotonic() + .3
            while time.monotonic() < end:
                if state().get("up") is not False:
                    raise RuntimeError("selected a VLESS header without a target response")
                time.sleep(.015)
            allow_payload.set()
            wait_state("spare", 4)
            delay = started["spare"] - started["primary"]
            if (baseline and delay < 6) or (not baseline and not 0 <= delay < 4):
                raise RuntimeError(f"unexpected standby start: {delay:.3f}s")
            print(f"PASS {'baseline' if baseline else 'candidate'}: spare header after {delay:.3f}s; "
                  f"confirmed active after {time.monotonic() - started['primary']:.3f}s")
        except BaseException:
            print(log.read_text(), file=sys.stderr)
            raise
        finally:
            allow_payload.set()
            finish.set()
            proc.kill()
            proc.wait()


if __name__ == "__main__":
    inside = sys.argv[1:2] == ["--inner"]
    args = sys.argv[4:] if inside else sys.argv[1:]
    if len(args) not in (1, 2) or (len(args) == 2 and args[1] != "baseline"):
        sys.exit(__doc__)
    main(Path(args[0]).resolve(), len(args) == 2)
