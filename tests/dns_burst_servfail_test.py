#!/usr/bin/env python3
"""Private-netns dnsd checks for the 2.4.10 fixes.

1. Burst: 300 questions sent at once from one client must all be answered. Before the fix the
   listening socket used net.core.rmem_default and the kernel dropped everything past ~30
   queued datagrams (RcvbufErrors); the client then waited its own 1-5 s timeout.
2. Silence: a question forwarded by the old path to an upstream that never answers must end in
   SERVFAIL within PENDING_TTL_SEC (+ tick), not in silence, and the resolver must say once a
   minute which name went unanswered and by which path.
"""
import argparse
import os
from pathlib import Path
import re
import select
import socket
import struct
import subprocess
import tempfile
import threading
import time

PORT = 15312
OLD_PATH_PORT = 15353          # "router DNS" for the old path; answers only when asked to


def question(name, qtype=1):
    return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0" + struct.pack("!HH", qtype, 1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    binary = str(args.binary.resolve(strict=True))
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("private network namespace required")
    # The default buffer is global (not per netns) and on routers is 208 KB; the test relies on it
    # being that small for the burst to overflow without the fix, so just report it.
    try: print("rmem_default", Path("/proc/sys/net/core/rmem_default").read_text().strip(), flush=True)
    except OSError: pass
    with tempfile.TemporaryDirectory(prefix="dns-burst-") as tmp:
        root = Path(tmp); state = root / "state"; state.mkdir()
        (root / "names").write_text("ruled.test\n")
        spec = root / "spec.yaml"; ctl = root / "ctl.sock"; log = root / "daemon.log"
        spec.write_text(f"""version: 2
lan: {{ devices: [lo] }}
lists:
  names: {{ domains_file: {root}/names }}
outputs:
  direct: {{ kind: direct }}
dns:
  cache: 64
  upstreams:
    fast: {{ url: "udp://127.0.0.2" }}
rules:
  - {{ name: ruled, to: [names], out: direct, resolve: realip, dns: fast }}
""")
        stop = threading.Event(); errors = []

        def answer(q, addr="192.0.2.7"):
            return q[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + q[12:] + \
                struct.pack("!HHHIH", 0xc00c, 1, 1, 60, 4) + socket.inet_aton(addr)

        def fast_server(sock):
            sock.settimeout(.1)
            while not stop.is_set():
                try: q, peer = sock.recvfrom(4096)
                except socket.timeout: continue
                except OSError: return
                try: sock.sendto(answer(q), peer)
                except Exception as exc: errors.append(repr(exc)); return

        # Old path: answers everything except names starting with "silent", which it swallows.
        def old_path_server(sock):
            sock.settimeout(.1)
            while not stop.is_set():
                try: q, peer = sock.recvfrom(4096)
                except socket.timeout: continue
                except OSError: return
                if q[13:19] == b"silent": continue
                try: sock.sendto(answer(q, "192.0.2.9"), peer)
                except Exception as exc: errors.append(repr(exc)); return

        fast = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); fast.bind(("127.0.0.2", 53))
        old = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); old.bind(("127.0.0.1", OLD_PATH_PORT))
        for s, fn in ((fast, fast_server), (old, old_path_server)):
            threading.Thread(target=fn, args=(s,), daemon=True).start()

        def ask(name, timeout=2, qtype=1):
            qid = int.from_bytes(os.urandom(2), "big")
            packet = struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + question(name, qtype)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c:
                c.settimeout(timeout); c.connect(("127.0.0.1", PORT)); c.send(packet)
                t0 = time.monotonic(); r = c.recv(4096)
            assert r[:2] == packet[:2], "wrong transaction id"
            assert r[12:12 + len(question(name, qtype))] == question(name, qtype), "question not echoed"
            return r[3] & 15, int.from_bytes(r[6:8], "big"), time.monotonic() - t0

        with log.open("w") as output:
            process = subprocess.Popen([binary, "daemon", "--supervise", "--allow-uid", str(os.geteuid()),
                                        "--socket", str(ctl), "--state-dir", str(state), "--spec", str(spec),
                                        "--dnsd-flag", "--listen-port", "--dnsd-flag", str(PORT),
                                        "--dnsd-flag", "--upstream-port", "--dnsd-flag", str(OLD_PATH_PORT)],
                                       stdout=output, stderr=output)
        try:
            until = time.monotonic() + 8
            while True:
                assert process.poll() is None, "daemon exited"
                try:
                    if ask("ready.ruled.test", .3)[1] == 1: break
                except (OSError, AssertionError): pass
                assert time.monotonic() < until, "resolver did not become ready"
                time.sleep(.05)

            # 1. Burst: 300 questions at once, mixed ruled (own upstream) and old-path names.
            n = 300
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
            c.connect(("127.0.0.1", PORT)); c.setblocking(False)
            ids = set()
            for i in range(n):
                name = (f"b{i}.ruled.test" if i % 2 else f"b{i}.other.test")
                qid = i + 1; ids.add(qid)
                c.send(struct.pack("!6H", qid, 0x0100, 1, 0, 0, 0) + question(name, (1, 28, 65)[i % 3]))
            got = set(); end = time.monotonic() + 6
            while time.monotonic() < end and len(got) < n:
                if select.select([c], [], [], .2)[0]:
                    r = c.recv(4096); got.add(int.from_bytes(r[:2], "big"))
            c.close()
            print(f"burst: {len(got & ids)}/{n} answered", flush=True)
            assert got >= ids, f"burst lost {len(ids - got)} of {n} questions"

            # 2. Silence on the old path: SERVFAIL, not a timeout.
            rcode, _, took = ask("silent.other.test", timeout=9)
            print(f"silent upstream: rcode={rcode} after {took:.1f}s", flush=True)
            assert rcode == 2, f"expected SERVFAIL, got rcode {rcode}"
            assert took < 8, f"SERVFAIL came too late ({took:.1f}s)"
            # The once-a-minute report names the question and the path.
            until = time.monotonic() + 3
            while not re.search(r"WARN dnsd: no answer from upstream to \d+ queries .*last: silent\.other\.test via router DNS", log.read_text()):
                assert time.monotonic() < until, "no unanswered-question report in the log"
                time.sleep(.1)
            # A normal question still works afterwards.
            assert ask("after.other.test")[1] == 1
            assert not errors, errors
            print("PASS burst fully answered; silent upstream -> SERVFAIL with a report", flush=True)
        finally:
            stop.set(); process.terminate(); process.wait(timeout=5)
            fast.close(); old.close()
            if __import__("sys").exc_info()[0]: print(log.read_text()[-5000:], flush=True)


if __name__ == "__main__":
    main()
