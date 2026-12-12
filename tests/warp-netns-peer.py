"""Local-only peer/origin, started inside the isolated peer namespace by warp-owner-netns.sh."""

import asyncio
import fcntl
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess as sp
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Geo(BaseHTTPRequestHandler):
    # Enabled only by a marker created inside the disposable mount namespace.
    # The provider never receives private keys. Don't log bodies or credentials.
    def provider(self):
        if self.client_address[0] != "192.0.2.1" or not Path("fake-provider").exists():
            self.send_error(403)
            return None
        n = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(n)) if 0 < n <= 2048 else None

    def reply(self, body, code=200):
        raw = json.dumps(body).encode()
        self.send_response(code)
        if code == 429:
            self.send_header("Retry-After", "900")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        body = self.provider()
        if body is None:
            return
        with open("api-events", "a") as f:
            print("POST", file=f)
        if Path("provider-429").exists():
            self.reply({}, 429)
            return
        key = body["key"]
        # Reserve a distinct inner address for the fresh identity; old peer stays up for rollback.
        if sys.argv[1] == "awg":
            sp.run(["wg", "set", "p1", "peer", key, "allowed-ips", "172.16.0.44/32"], check=True)
            sp.run(["ip", "route", "replace", "172.16.0.44/32", "dev", "p1"], check=True)
        self.reply(
            {
                "id": "local-new-device",
                "token": "fixture-only",
                "config": {
                    "peers": [{"public_key": Path("server-public").read_text().strip()}],
                    "interface": {"addresses": {"v4": "172.16.0.44"}},
                },
            }
        )

    def do_PATCH(self):
        body = self.provider()
        if body is None:
            return
        assert (
            self.path.endswith("/local-new-device")
            and self.headers.get("Authorization") == "Bearer fixture-only"
        )
        op = "enable" if "warp_enabled" in body else "enroll"
        with open("api-events", "a") as f:
            print(op, file=f)
        if op == "enable":
            self.reply({"warp_enabled": True})
        else:
            assert body.get("key_type") == "secp256r1" and body.get("tunnel_type") == "masque"
            public = sp.check_output(["openssl", "pkey", "-in", "leaf.key", "-pubout"]).decode()
            self.reply(
                {
                    "config": {
                        "peers": [{"public_key": public, "endpoint": {"v4": "192.0.2.2:443"}}],
                        "interface": {"addresses": {"v4": "172.16.0.44"}},
                    }
                }
            )

    def do_GET(self):
        ip = self.client_address[0]
        wan = ip == "192.0.2.1"
        if wan and Path("wan-down").exists():
            self.send_error(503)
            return
        if not wan and ip not in ("172.16.0.2", "172.16.0.3", "172.16.0.99", "172.16.0.44"):
            self.send_error(403)
            return
        cc = "DE" if wan else Path("country-" + ip).read_text().strip()
        # Фильтр смотрит на колонию. Одной смены loc для отказа недостаточно.
        colo, city = {"DE": ("FRA", "Frankfurt"), "RU": ("DME", "Moscow")}[cc]
        if self.path == "/cdn-cgi/trace":
            body = (f"colo={colo}\nloc=" + cc + "\nwarp=" + ("off" if wan else "on") + "\n").encode()
        elif self.path in (
            "/dns-query?name=speed.cloudflare.com&type=A",
            "/dns-query?name=api.cloudflareclient.com&type=A",
        ):
            body = b'{"Status":0,"Answer":[{"type":1,"data":"1.1.1.1"}]}'
        elif not wan and self.path == "/meta":
            body = json.dumps({"colo": {"iata": colo, "cca2": cc, "city": city}}).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Echo(socketserver.StreamRequestHandler):
    def handle(self):
        for line in self.rfile:
            self.wfile.write(self.client_address[0].encode() + b" " + line)


async def masque(probe_only=False, scan_probe=False):
    from aioquic.asyncio import QuicConnectionProtocol, serve
    from aioquic.h3.connection import H3Connection
    from aioquic.h3.events import DatagramReceived, HeadersReceived
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ProtocolNegotiated

    if not probe_only:
        fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", b"edge", 0x1001))
        sp.run(["ip", "link", "set", "edge", "up"], check=True)
        for ip in ("172.16.0.2", "172.16.0.3", "172.16.0.99", "172.16.0.44"):
            sp.run(["ip", "route", "replace", ip + "/32", "dev", "edge"], check=True)
    sessions = {}

    class Tunnel(QuicConnectionProtocol):
        h3 = None

        def quic_event_received(self, event):
            if isinstance(event, ProtocolNegotiated):
                self.h3 = H3Connection(self._quic, enable_webtransport=True)
            if not self.h3:
                return
            for e in self.h3.handle_event(event):
                if isinstance(e, HeadersReceived):
                    h = dict(e.headers)
                    valid = h.get(b":method") == b"CONNECT" and h.get(b":protocol") == b"cf-connect-ip"
                    self.h3.send_headers(e.stream_id, [(b":status", b"200" if valid else b"400")])
                    self.transmit()
                if isinstance(e, DatagramReceived) and e.data[:1] == b"\x00":
                    ip = e.data[1:]
                    if len(ip) < 20 or ip[0] >> 4 != 4:
                        continue
                    if probe_only or (
                        ip[9] == 1
                        and len(ip) >= 28
                        and ip[20] == 8
                        and ip[16:20] == socket.inet_aton("1.1.1.1")
                    ):
                        # Reply on the same connection, even for simultaneous scan probes.
                        # Echo inside QUIC only. No raw socket, routes, or traffic to the inner address.
                        if len(ip) < 28 or ip[9] != 1 or ip[20] != 8:
                            continue
                        if scan_probe:
                            with open("probe-sources", "a") as f:
                                print(socket.inet_ntoa(ip[12:16]), file=f)
                        pkt = bytearray(ip)
                        pkt[12:16], pkt[16:20] = ip[16:20], ip[12:16]
                        pkt[20] = 0
                        c = int.from_bytes(pkt[22:24], "big") + 0x800
                        pkt[22:24] = ((c & 65535) + (c >> 16)).to_bytes(2, "big")
                        self.h3.send_datagram(e.stream_id, b"\0" + pkt)
                        self.transmit()
                        continue
                    # Probe sessions on different ports may have identical inner addresses.
                    # Route echo replies by ICMP identifier, ordinary connections by slot address.
                    key = (ip[12:16], ip[24:26] if ip[9] == 1 else b"")
                    sessions[key] = (self, e.stream_id)
                    os.write(fd, ip)

    def outgoing():
        ip = os.read(fd, 65535)
        key = (ip[16:20], ip[24:26] if ip[9] == 1 else b"")
        if key in sessions:
            proto, sid = sessions[key]
            proto.h3.send_datagram(sid, b"\0" + ip)
            proto.transmit()

    if not probe_only:
        asyncio.get_running_loop().add_reader(fd, outgoing)
    config = QuicConfiguration(
        is_client=False, alpn_protocols=["h3"], max_datagram_frame_size=65536, max_datagram_size=1450
    )
    config.load_cert_chain("leaf.pem", "leaf.key")
    servers = [
        await serve(
            "127.66.0.10" if scan_probe else "127.0.0.1" if probe_only else "192.0.2.2",
            p,
            configuration=config,
            create_protocol=Tunnel,
        )
        for p in ((8443,) if scan_probe else (0,) if probe_only else (443, 500))
    ]
    if probe_only:
        print(servers[0]._transport.get_extra_info("sockname")[1], flush=True)
    Path("peer-ready").touch()
    await asyncio.Event().wait()


if __name__ == "__main__" and sys.argv[1] in ("probe", "scan-probe"):
    asyncio.run(masque(True, sys.argv[1] == "scan-probe"))
elif __name__ == "__main__":
    http = ThreadingHTTPServer(("1.1.1.1", 443), Geo)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain("leaf.pem", "leaf.key")
    http.socket = tls.wrap_socket(http.socket, server_side=True)
    echo = socketserver.ThreadingTCPServer(("203.0.113.7", 8080), Echo)
    for server in (http, echo):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    if sys.argv[1] == "masque":
        asyncio.run(masque())
    else:
        Path("peer-ready").touch()
        threading.Event().wait()
