#!/usr/bin/env python3
"""Exercise the client and upstream selection, with only loopback DNS servers."""
import json
import selectors
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from pathlib import Path


def answer(q, role):
    p, labels = 12, []
    while q[p]:
        labels.append(q[p + 1:p + 1 + q[p]].decode())
        p += q[p] + 1
    name = ".".join(labels).lower()
    qt = int.from_bytes(q[p + 1:p + 3], "big")
    assert qt in (1, 28)
    if role == "refused":
        rcode, ips = 5, []
    elif name == "timeout.test":
        return None
    elif name == "absent.test":
        rcode, ips = 3, []
    elif name == "fake.test":
        rcode, ips = 0, ["198.19.1.1", "0.0.0.0"] if qt == 1 else ["fdfe:dcba:9876::1", "::"]
    elif qt == 1:
        rcode, ips = 0, ["198.18.0.5", "192.0.2.8", "192.0.2.8"]
    else:
        rcode, ips = 0, ["fdfe:dcba:9876::c612:5", "::ffff:198.18.10.1", "2001:db8::8"]
    wire = q[:2] + struct.pack("!5H", 0x8180 | rcode, 1, len(ips), 0, 0) + q[12:p + 5]
    for ip in ips:
        packed = socket.inet_pton(socket.AF_INET if qt == 1 else socket.AF_INET6, ip)
        wire += struct.pack("!HHHIH", 0xC00C, qt, 1, 30, len(packed)) + packed
    return wire


def main(binary):
    seen = set()
    errors = []
    stop = threading.Event()
    with tempfile.TemporaryDirectory() as tmp, selectors.DefaultSelector() as sel:
        ports = {}
        for role in ("refused", "good", "wrong"):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            sel.register(sock, selectors.EVENT_READ, role)
            ports[role] = sock.getsockname()[1]

        def serve():
            try:
                while not stop.is_set():
                    for key, _ in sel.select(0.05):
                        q, peer = key.fileobj.recvfrom(1024)
                        seen.add(key.data)
                        wire = answer(q, key.data)
                        if wire:
                            key.fileobj.sendto(wire, peer)
            except Exception as e:
                errors.append(e)

        worker = threading.Thread(target=serve)
        worker.start()
        try:
            spec = Path(tmp, "spec custom.yaml")
            domains = Path(tmp, "domains.txt")
            domains.write_text("both.test\n")
            config = f"""version: 2
outputs:
  vpn: {{ kind: interface, device: lo }}
lists:
  matched: {{ domains_file: "{domains}" }}
dns:
  mode: fakeip
  upstream: group
  other: wrong
  upstreams:
    refused: {{ url: "udp://127.0.0.1:{ports['refused']}" }}
    good: {{ url: "udp://127.0.0.1:{ports['good']}" }}
    wrong: {{ url: "udp://127.0.0.1:{ports['wrong']}" }}
    group: {{ servers: [refused, good], mode: failover }}
rules:
  - {{ name: matched, to: [matched], out: vpn, dns: wrong }}
"""

            def run(code, *args):
                p = subprocess.run(
                    [binary, "resolve", "--spec", str(spec), "--state-dir", tmp, *args],
                    text=True, capture_output=True, timeout=8,
                )
                assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
                return p.stdout

            spec.write_text(config)
            result = json.loads(run(1, "--json", "--timeout", "300", "Both.test.",
                                    "absent.test", "fake.test", "timeout.test"))
            ips = ["192.0.2.8", "2001:db8::8"]
            assert result == {
                "results": [{"name": "Both.test.", "addresses": ips}] +
                           [{"name": n, "addresses": []} for n in
                            ("absent.test", "fake.test", "timeout.test")],
                "unresolved": 3,
            }, result
            assert seen == {"refused", "good"}, seen
            names = [f"host-{i}.test" for i in range(128)]
            assert run(0, *names).splitlines() == [f"{n}\t{ip}" for n in names for ip in ips]
            assert not run(2, *names, "excess.test")
            assert not run(2, "bad..test")
            # An explicitly configured dns.other can also serve as the sole default.
            spec.write_text(config.replace("  upstream: group\n", ""))
            assert run(0, "both.test") == "".join(f"both.test\t{ip}\n" for ip in ips)
            spec.write_text(config.replace("  upstream: group\n", "").replace("  other: wrong\n", ""))
            assert not run(2, "both.test")
        finally:
            stop.set()
            worker.join()
            for key in list(sel.get_map().values()):
                key.fileobj.close()
    assert not errors, errors
    print("dns-resolve: A/AAAA, failover, fake ranges, deadline, limits and no rule/system fallback")


if __name__ == "__main__":
    main(sys.argv[1])
