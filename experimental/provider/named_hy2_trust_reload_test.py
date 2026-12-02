#!/usr/bin/env python3
"""Reapply identical JSON after rotating the CA of a real named Hysteria2 outbound."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

from managed_baseline import proc_stats
from named_hy2_goodput import udp_to
from named_hy2_terminal_test import config, settled
from named_vless_capacity_test import Target, exchange, finish
from prototype_hy2_outbound_test import cli_peer, closed_status, count, flow, peer_echo_sockets
from hy2_tcp_client_test import certificate
from prototype_test import control, core
from socks_loopback_test import Server


def nft(rules):
    subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True, timeout=5)


def redirect(service, peer):
    # NAT sees only the first packet of a new connection. Established QUIC
    # sockets keep their mapping, even as the virtual endpoint changes owner.
    nft("flush chain ip rotation output\n"
        f"add rule ip rotation output ip daddr 127.0.0.1 udp dport {service} "
        f"counter dnat to 127.0.0.1:{peer}\n")


def new_connections():
    listing = subprocess.check_output(["nft", "-j", "list", "chain", "ip", "rotation", "output"], timeout=5)
    rule, = (obj["rule"] for obj in json.loads(listing)["nftables"] if "rule" in obj)
    counter, = (expr["counter"] for expr in rule["expr"] if "counter" in expr)
    return counter["packets"]


def replace_ca(path, contents):
    temporary = path.with_suffix(".next")
    temporary.write_bytes(contents)
    temporary.replace(path)


def state(ctl, revision, clients, retained):
    until = time.monotonic() + 5
    while True:
        pid, st = closed_status(ctl)
        if (st["revision"], st["generation"], st["activeClients"], st["retainedGenerations"]) == (
                revision, revision, clients, retained):
            return pid
        assert time.monotonic() < until, (revision, clients, retained, st)
        time.sleep(.025)


def rejected(via, target, pid):
    dest = target.server_address[1]
    accepts, before = count(target), new_connections()
    with flow(via, dest, code=1):
        pass
    assert new_connections() > before, "failure did not exercise the redirected peer"
    assert count(target) == accepts and not peer_echo_sockets(pid, dest), "unexpected connection to target"


@contextlib.contextmanager
def framed_target():
    with Server(("127.0.0.1", 0), Target) as target:
        target.accepted = 0
        target.lock = threading.Lock()
        thread = threading.Thread(target=target.serve_forever)
        thread.start()
        try:
            yield target
        finally:
            target.shutdown()
            thread.join()


def run(binary, hysteria, root):
    live = root / "live.pem"
    env = {"STEER_LAB_HY2_TOKEN": "test-rotation-token", "STEER_TEST_HY2_CA": str(live)}
    store = root / "state"
    store.mkdir(mode=0o700)
    record = store / "config.json"
    with contextlib.ExitStack() as peers, framed_target() as target:
        def start_peer(name):
            folder = root / name
            folder.mkdir()
            ca, _, crt, key = certificate(folder)
            port, pid = peers.enter_context(cli_peer(hysteria, crt, key, env))
            return ca.read_bytes(), port, pid

        # Reserve the virtual endpoint while the two servers choose their ports.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
            reserve.bind(("127.0.0.1", 0))
            service = reserve.getsockname()[1]
            ca_a, port_a, pid_a = start_peer("A")
            ca_b, port_b, pid_b = start_peer("B")
        assert ca_a != ca_b and pid_a != pid_b and len({port_a, port_b, service}) == 3
        dest = target.server_address[1]
        # Reserve the SOCKS ingress while config() allocates its other listener.
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            via = reserve.getsockname()[1]
            doc = config(via, service)
        wire = json.dumps(doc, separators=(",", ":"))  # same serializer as control()

        def host(revision):
            return core(binary, root, wire, expected_revision=revision, state_directory=store, extra_env=env)

        nft("add table ip rotation\n"
            "add chain ip rotation output { type nat hook output priority -100; policy accept; }\n")
        redirect(service, port_a)
        replace_ca(live, ca_a)
        with host(1) as ctl:
            pid = state(ctl, 1, 0, 1)
            idle = proc_stats(pid)["fd"]
            original = record.read_bytes()
            with flow(via, dest) as old:
                exchange([old], "before")
                assert state(ctl, 1, 1, 1) == pid
                origin_a = peer_echo_sockets(pid_a, dest)
                quic_a = set(udp_to(pid, service))
                assert len(origin_a) == len(quic_a) == 1
                assert not peer_echo_sockets(pid_b, dest) and not peer_echo_sockets(pid, dest)

                redirect(service, port_b)
                replace_ca(live, ca_b)
                rejected(via, target, pid)
                exchange([old], "new-file-old-trust")
                replace_ca(live, b"not a trust certificate\n")
                assert control(ctl, "VALIDATE", doc)[0] == 422
                assert control(ctl, "APPLY", doc, 1)[0] == 422 and record.read_bytes() == original
                assert state(ctl, 1, 1, 1) == pid and peer_echo_sockets(pid_a, dest) == origin_a
                assert set(udp_to(pid, service)) == quic_a
                exchange([old], "rollback")

                replace_ca(live, ca_b)
                assert control(ctl, "VALIDATE", doc)[0] == 200 and record.read_bytes() == original
                rejected(via, target, pid)
                assert state(ctl, 1, 1, 1) == pid
                assert control(ctl, "APPLY", doc, 1)[0] == 200
                assert state(ctl, 2, 1, 2) == pid
                assert control(ctl, "GET")[1]["document"] == doc
                with flow(via, dest) as new:
                    exchange([old, new], "after-same-document")
                    origin_b = peer_echo_sockets(pid_b, dest)
                    both = set(udp_to(pid, service))
                    assert len(origin_b) == 1 and peer_echo_sockets(pid_a, dest) == origin_a
                    assert quic_a < both and len(both) == 2
                    assert count(target) == 2 and not peer_echo_sockets(pid, dest)
                    # The new generation must not fall back to A, nor may the
                    # failed handshake disturb either established connection.
                    redirect(service, port_a)
                    rejected(via, target, pid)
                    assert state(ctl, 2, 2, 2) == pid and set(udp_to(pid, service)) == both
                    assert peer_echo_sockets(pid_a, dest) == origin_a and peer_echo_sockets(pid_b, dest) == origin_b
                    exchange([old, new], "generation-isolation")
                    finish(old)
                    assert state(ctl, 2, 1, 1) == pid
                    exchange([new], "old-generation-released")
                    finish(new)
            settled(ctl, pid, idle)
            assert state(ctl, 2, 0, 1) == pid
            committed = record.read_bytes()
            assert committed != original
            for secret in (b"BEGIN CERTIFICATE", str(live).encode(), env["STEER_LAB_HY2_TOKEN"].encode()):
                assert secret not in committed

        # One persisted revision, two restarts: no trust bytes survive in the store.
        redirect(service, port_b)
        replace_ca(live, ca_a)
        with host(2) as ctl:
            rejected(via, target, state(ctl, 2, 0, 1))
            assert record.read_bytes() == committed and count(target) == 2
        replace_ca(live, ca_b)
        with host(2) as ctl:
            restarted = state(ctl, 2, 0, 1)
            with flow(via, dest) as fresh:
                exchange([fresh], "recovered")
                assert len(peer_echo_sockets(pid_b, dest)) == 1 and not peer_echo_sockets(restarted, dest)
                finish(fresh)
            assert state(ctl, 2, 0, 1) == restarted and record.read_bytes() == committed
            assert count(target) == 3
        print(f"PASS: unchanged document, CA A -> B; old and new sockets pinned; "
              f"revision 2 recovered; 3 target accepts; {idle} core FDs after release")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core", type=Path, required=True)
    parser.add_argument("--hysteria-cli", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires Python assertions")
    here = [os.readlink("/proc/self/ns/" + key) for key in ("net", "mnt", "pid")]
    key = "STEER_TRUST_RELOAD_PARENT"
    if key not in os.environ:
        os.execvpe("unshare", ["unshare", "--net", "--mount", "--pid", "--fork", "--kill-child", "--mount-proc",
                               "--propagation", "private", sys.executable, "-B", __file__, *sys.argv[1:]],
                   {"PATH": os.environ["PATH"], "LC_ALL": "C", key: json.dumps(here)})
    parent = json.loads(os.environ[key])
    if (len(parent) != len(here) or any(a == b for a, b in zip(here, parent))
            or os.getpid() != 1 or socket.if_nameindex() != [(1, "lo")]):
        parser.error("refusing to alter nft outside fresh loopback-only net/mount/PID namespaces")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
    with tempfile.TemporaryDirectory(prefix="named-hy2-ca-") as directory:
        run(args.core.resolve(strict=True), args.hysteria_cli.resolve(strict=True), Path(directory))


if __name__ == "__main__":
    main()
