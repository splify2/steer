#!/usr/bin/env python3
"""D2. Deterministic losses on an isolated loopback UDP forwarding path."""
import argparse
import contextlib
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading

from hy2_adapter_test import Echo, command, line
from prototype_hy2_test import fixtures
from prototype_hy2_udp_test import DatagramEcho
from prototype_test import core


class LossPath:
    def __init__(self, server):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.1)
        self.server = server
        self.address = "127.0.0.1:" + str(self.socket.getsockname()[1])
        self.drop = "initial"
        self.counts = {"initial": 0, "data": 0, "datagram": 0}
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.forward)
        self.thread.start()

    def forward(self):
        client = None
        while not self.done.is_set():
            try:
                packet, addr = self.socket.recvfrom(65535)
            except socket.timeout:
                continue
            if addr == self.server:
                if client:
                    self.socket.sendto(packet, client)
                continue
            if client is None:
                client = addr
            if addr != client:
                continue
            phase = self.drop
            if phase and len(packet) >= 900:
                self.counts[phase] += 1
                self.drop = None
                continue
            self.socket.sendto(packet, self.server)

    def close(self):
        self.done.set()
        self.thread.join(3)
        self.socket.close()
        assert not self.thread.is_alive()


def check(host, client, directory):
    cert, key, _ = fixtures(directory)
    token = secrets.token_urlsafe(24)
    env = dict(os.environ, STEER_LAB_EXPECT_UDP="1", STEER_LAB_HY2_TOKEN=token,
               STEER_LAB_CA_FILE=str(cert), STEER_D2_KEY=str(key))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
        reserve.bind(("127.0.0.1", 0))
        address = reserve.getsockname()
    listener = dict(id="hy2", protocol="hysteria2", listen=dict(address=address[0], port=address[1]),
                    auth=dict(type="password", principal_id="alice", password_ref="env:STEER_LAB_HY2_TOKEN"),
                    tls=dict(certificate_ref="env:STEER_LAB_CA_FILE", private_key_ref="env:STEER_D2_KEY"))
    document = dict(prototype="steer-linux-v1", listeners=[listener],
                    routing=dict(default="block", rules=[dict(id="allow", inbound="hy2",
                                                              principal="alice", action="direct")]))
    with core(str(host), directory, document, extra_env=env), contextlib.ExitStack() as stack:
        tcp = Echo()
        stack.callback(tcp.close)
        udp = DatagramEcho()
        stack.callback(udp.close)
        subprocess.run([client, f"{address[0]}:{address[1]}", "managed-web"],
                       env=env, timeout=15, check=True)
        assert not tcp.count() and not udp.count()
        path = LossPath(address)
        stack.callback(path.close)
        with subprocess.Popen([client, path.address], env=env, text=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as peer:
            try:
                assert line(peer, timeout=8) == "READY HY2 TCP"
                assert path.counts["initial"] == 1
                path.drop = "data"
                command(peer, "echo " + tcp.address + " 524288", "PASS echo")
                assert path.counts["data"] == 1
                command(peer, "udp-open flow " + udp.address + " 3000", "PASS udp-open")
                before = udp.count()
                path.drop = "datagram"
                command(peer, "udp-reject flow " + udp.address + " 3000", "PASS udp-reject")
                assert path.counts["datagram"] == 1 and udp.count() == before
                command(peer, "udp-send flow " + udp.address + " 3000", "PASS udp-send")
                assert udp.count() == before+1
                command(peer, "echo " + tcp.address + " 65536", "PASS echo")
                command(peer, "quit", "PASS quit")
                assert peer.wait(timeout=4) == 0
            finally:
                if peer.poll() is None:
                    peer.kill()
                    peer.wait(timeout=4)
                diagnostic = peer.stderr.read().replace(token, "<redacted>")
                if peer.returncode:
                    print(diagnostic[:512])
        print("PASS HY2 loss, stream recovery and same-session UDP recovery", path.counts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True, type=Path)
    parser.add_argument("--client", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as td:
        check(args.host.resolve(strict=True), args.client.resolve(strict=True), Path(td))
