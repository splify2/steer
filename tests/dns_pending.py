"""Очередь dnsd на петле. У каждого теста свой резолвер с чистой таблицей."""
import errno
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

BINARY = sys.argv.pop(1)
LOCAL = "127.0.0.1"
OPT = struct.pack("!BHHIH", 0, 41, 1232, 0x8000, 0)


def query(i, name="same.test", flags=0x100, opt=b"", qt=1):
    labels = b"".join(bytes([len(s)]) + s.encode() for s in name.split("."))
    return struct.pack("!6H", i, flags, 1, 0, 0, int(bool(opt))) + labels + struct.pack("!BHH", 0, qt, 1) + opt


def reply(q, code=0):
    return q[:2] + bytes([0x81, 0x80 | code]) + q[4:]


class Pending(unittest.TestCase):
    def udp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.settimeout(2)
        s.bind((LOCAL, 0))
        return s

    def start(self, *args, legacy=False, group=False, other=False, url=None, env=None):
        self.old = self.udp()
        self.up = self.udp()
        self.client = self.udp()
        # dnsd advertises UDP readiness even if the optional TCP bind fails.
        # Reserve a port available to both protocols, after binding all peers.
        for _ in range(32):
            with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
                tcp.bind(("", 0))
                number = tcp.getsockname()[1]
                try:
                    udp.bind(("", number))
                except OSError as error:
                    if error.errno != errno.EADDRINUSE:
                        raise
                    continue
                self.dst = LOCAL, number
                break
        else:
            self.fail("no shared TCP/UDP port for dnsd")
        self.client.connect(self.dst)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        spec = Path(tmp.name, "spec")
        names = Path(tmp.name, "names")
        names.write_text("ruled.test\n")
        choose = "" if legacy else ", dns: " + ("both" if group else "fast")
        extra = f"""    second: {{ url: "udp://127.0.0.1:{self.old.getsockname()[1]}" }}
    both: {{ servers: [fast, second], mode: race }}
""" if group else ""
        url = url or f"udp://127.0.0.1:{self.up.getsockname()[1]}"
        spec.write_text(f"""version: 2
lan: {{ devices: [lo] }}
outputs:
  direct: {{ kind: direct }}
lists:
  names: {{ domains_file: "{names}" }}
dns:
  cache: 64
  {"other: fast" if other else ""}
  upstreams:
    fast: {{ url: '{url}' }}
{extra}rules:
  - {{ name: chosen, to: [names], out: direct, resolve: realip{choose} }}
""")
        self.log = Path(tmp.name, "log")
        with self.log.open("w") as log:
            proc = subprocess.Popen([BINARY, "--listen-port", str(self.dst[1]), "--state-dir", tmp.name,
                                     "--spec", str(spec), "--upstream-port", str(self.old.getsockname()[1]),
                                     *args], stderr=log, env=dict(os.environ, **(env or {})))
        self.proc = proc
        self.addCleanup(self.stop, proc)
        end = time.monotonic() + 3
        while "listening on" not in self.log.read_text():
            self.assertTrue(proc.poll() is None and time.monotonic() < end, self.log.read_text())
            time.sleep(.01)
        self.assertNotIn(f"TCP на :{number} не слушается", self.log.read_text())

    @staticmethod
    def stop(proc):
        proc.terminate()
        try:
            proc.wait(timeout=3)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    def status(self):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(str(self.log.parent / "dnsd.sock"))
            with s.makefile() as f:
                return json.load(f)

    def test_bootstrap(self):
        for kind in ("name", "tc", "oversize"):
            with self.subTest(kind=kind), self.udp() as server:
                with subprocess.Popen([BINARY, "--bootstrap", str(server.getsockname()[1])]) as proc:
                    q, peer = server.recvfrom(1024)
                    head = reply(q)[:6] + b"\x00\x01" + q[8:]
                    a = head + struct.pack("!HHHIHI", 0xc00c, 1, 1, 120, 4, 0xc0000201)
                    if kind == "name":
                        a = a.replace(b"boot", b"else")
                    if kind == "tc":
                        a = a[:2] + b"\x83" + a[3:]
                    if kind == "oversize":
                        a += bytes(1500)
                    server.sendto(a, peer)
                    self.assertEqual(proc.wait(timeout=2), 0)

    def test_log(self):
        url = 'https://127.0.0.1/dns-query?tag="a"'
        self.start(url=url)
        self.assertEqual(self.status()["upstreams"][0]["url"], url)

    def test_reload(self):
        # Апстрим A сохранён, но после смены таблицы это имя спрашивают у B.
        with tempfile.TemporaryDirectory() as tmp, self.udp() as port:
            self.log = Path(tmp, "log")
            rules = Path(tmp, "names")
            rules.write_text("switch.test\n")
            a, b, client = self.udp(), self.udp(), self.udp()
            addr = port.getsockname()
            port.close()
            client.settimeout(3)

            def table(label, number):
                rows = "".join(f"{key}|udp://127.0.0.1:{sock.getsockname()[1]}|-|0|-|-\n"
                               for key, sock in (("A", a), ("B", b)))
                return (f"1 2 64 1 300 30\n{label}|out{label}|1|4|{label}|{rules}|dns:{number}\n" + rows).encode()

            ctrl, child = socket.socketpair()
            with ctrl, child, ctrl.makefile("rb") as receipts:
                ctrl.settimeout(2)
                ctrl.sendall(table("first", 1))
                fd = child.fileno()
                with subprocess.Popen([BINARY, "--listen-port", str(addr[1]), "--state-dir", tmp,
                                       "--table-fd", str(fd)], pass_fds=(fd,), stderr=subprocess.PIPE) as p:
                    child.close()
                    try:
                        self.assertEqual(receipts.read(9), struct.pack("!QB", 1, 1))
                        q = query(222, "held.switch.test")
                        client.sendto(q, addr)
                        x, peer = a.recvfrom(1024)
                        ctrl.sendall(f"1\ns|bad|0|4|bad|{tmp}/missing\n".encode() + table("second", 2))
                        self.assertEqual(receipts.read(18), struct.pack("!QBQB", 2, 2, 3, 1))
                        row, = self.status()["names"]
                        self.assertEqual((row["channel"], row["out"], row["dns"]), ("first", "outfirst", "B"))
                        a.sendto(reply(x), peer)
                        self.assertEqual(client.recv(1024), reply(q))
                        client.sendto(q, addr)
                        y, other = b.recvfrom(1024)
                        b.sendto(reply(y, 3), other)
                        self.assertEqual(client.recv(1024), reply(q, 3))
                        client.sendto(q, addr)
                        self.assertEqual(client.recv(1024), reply(q, 3))
                        status = self.status()
                        self.assertEqual(status["cache"]["hits"], 1)
                        row, = status["names"]
                        self.assertEqual((row["channel"], row["out"], row["count"]), ("second", "outsecond", 3))
                    finally:
                        self.stop(p)

    def test_other(self):
        self.start(other=True)
        self.client.send(query(41, "late.test"))
        a, pa = self.up.recvfrom(4096)
        time.sleep(.02)
        self.client.send(query(42, "down.test"))
        b, pb = self.old.recvfrom(4096)
        self.old.sendto(reply(b), pb)
        self.assertEqual(self.client.recv(4096), reply(query(42, "down.test")))
        self.up.sendto(reply(a), pa)
        self.assertEqual(self.client.recv(4096), reply(query(41, "late.test")))
        self.assertGreater(self.status()["other"]["pause"], 0)

    def test_log_deadline(self):
        self.start(env={"DNS_TEST_DLOG": "1"})
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(str(self.log.parent / "dnsd.sock"))
            with s.makefile("rb") as f:
                self.assertEqual(f.read(), b"{")

    def test_register(self):
        for slot in ("1", "2"):
            with self.subTest(slot=slot), self.udp() as port:
                dst = port.getsockname()
                port.close()
                with tempfile.TemporaryDirectory() as d:
                    cfg = Path(d, "spec")
                    cfg.write_text('{"schema":1,"outputs":{"direct":{"kind":"direct"}},"channels":[]}')
                    with subprocess.Popen([BINARY, "--listen-port", str(dst[1]), "--state-dir", d,
                                           "--spec", str(cfg)], env=dict(os.environ, DNS_TEST_ADD=slot),
                                          stderr=subprocess.PIPE) as p:
                        try:
                            self.assertEqual(p.wait(timeout=1), 1)
                            self.assertIn(b"epoll", p.stderr.read())
                        finally:
                            p.terminate()

    def test_pool_close(self):
        self.start("--upstream-origdst", env={"DNS_TEST_POOL": "1"})
        self.proc.terminate()
        self.assertEqual(self.proc.wait(timeout=2), 0)

    def test_pool_epoll(self):
        self.start("--upstream-origdst", env={"DNS_TEST_POOL": "1", "DNS_TEST_EPOLL": "1"})
        q = query(17)
        self.client.send(q)
        sent, peer = self.old.recvfrom(4096)
        self.old.sendto(reply(sent), peer)
        self.assertEqual(self.client.recv(4096), reply(q))

    def test_idle(self):
        self.start(env={"DNS_TEST_IDLE": "1"})
        with socket.create_connection(self.dst, 2) as c:
            q = query(451, "a.ruled.test")
            c.sendall(struct.pack("!H", len(q)) + q)
            sent, peer = self.up.recvfrom(4096)
            self.up.sendto(reply(sent), peer)
            self.assertEqual(c.recv(2 + len(q), socket.MSG_WAITALL)[2:], reply(q))
            self.assertEqual(c.recv(1), b"")

    def test_output(self):
        with tempfile.TemporaryDirectory() as d:
            release = Path(d, "release")
            self.start(env={"DNS_TEST_STALL": str(release)})
            with socket.create_connection(self.dst, 2) as c:
                q = query(452, "a.ruled.test")
                c.sendall(struct.pack("!H", len(q)) + q)
                sent, peer = self.up.recvfrom(4096)
                self.up.sendto(reply(sent), peer)
                end = time.monotonic() + 2
                while "запись занята" not in self.log.read_text():
                    self.assertLess(time.monotonic(), end)
                    time.sleep(.01)
                time.sleep(1.05)
                for _ in range(32):
                    other = socket.create_connection(self.dst, 2)
                    self.addCleanup(other.close)
                time.sleep(.1)
                release.touch()
                self.assertEqual(c.recv(2 + len(q), socket.MSG_WAITALL)[2:], reply(q))

    def test_buffer(self):
        subprocess.run([BINARY, "--buffer"], check=True)

    def test_signal(self):
        for sig in (signal.SIGTERM, signal.SIGHUP):
            with self.subTest(sig=sig):
                self.start(env={"DNS_TEST_SIGNAL": str(int(sig))})
                if sig == signal.SIGTERM:
                    self.assertEqual(self.proc.wait(timeout=1), 0)
                else:
                    end = time.monotonic() + 1
                    while self.log.read_text().count("1 rule(s)") < 2:
                        self.assertLess(time.monotonic(), end, self.log.read_text())
                        time.sleep(.01)

    def test_quota_group(self):
        self.check_quota(True)

    def test_quota(self):
        self.check_quota(False)

    def check_quota(self, group):
        self.start(group=group)
        self.up.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        with socket.create_connection(self.dst, 2) as c:
            def frame(q):
                return struct.pack("!H", len(q)) + q
            qs = [query(i, f"q{i:03}.ruled.test") for i in range(130)]
            c.sendall(b"".join(map(frame, qs)))
            c.shutdown(socket.SHUT_WR)
            sent = [self.up.recvfrom(4096) for _ in qs]
            if group:
                for _ in qs:
                    self.old.recvfrom(4096)
            with self.subTest("в апстриме осталось только 128 вопросов"):
                if group:
                    self.assertEqual(self.status()["upstreams"][1]["inflight"], 128)
                self.assertEqual(self.status()["upstreams"][0]["inflight"], 128)
            # Два старых ответа и повтор последнего не должны уйти клиенту.
            for q, peer in sent + sent[-1:]:
                self.up.sendto(reply(q), peer)
            size = len(frame(qs[0]))
            got = [c.recv(size, socket.MSG_WAITALL) for _ in qs]
            self.assertEqual(got[:2], [frame(reply(q, 2)) for q in qs[:2]])
            self.assertCountEqual(got[2:], [frame(reply(q)) for q in qs[2:]])
            self.assertEqual(c.recv(1), b"")
            self.assertEqual(self.status()["upstreams"][0]["inflight"], 0)

    def test_burst(self):
        self.start()
        for sock in (self.client, self.up, self.old):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        qs = [query(i, f"b{i}.ruled.test" if i % 2 else f"b{i}.test") for i in range(300)]
        for q in qs:
            self.client.send(q)
        for server in (self.old, self.up):
            for _ in range(150):
                q, peer = server.recvfrom(4096)
                server.sendto(reply(q), peer)
        self.assertCountEqual([self.client.recv(4096) for _ in qs], [reply(q) for q in qs])

    def test_client_header(self):
        self.start()
        self.client.send(b"x")
        self.client.send(reply(query(1)))
        self.client.send(query(2))
        q, _ = self.old.recvfrom(4096)
        self.assertEqual(q[2:], query(2)[2:])

    def test_orig_id(self):
        self.start("--upstream-origdst")
        self.client.send(query(1))
        self.client.send(query(2))
        a, pa = self.old.recvfrom(4096)
        b, pb = self.old.recvfrom(4096)
        self.assertNotEqual(a[:2], b[:2])
        self.old.sendto(reply(b), pb)
        self.old.sendto(reply(a), pa)
        self.assertEqual({self.client.recv(4096), self.client.recv(4096)}, {reply(query(1)), reply(query(2))})

    def test_reuse(self):
        self.start()
        for i in range(65):
            self.client.send(query(i))
            q, peer = self.old.recvfrom(4096)
            if i == 0:
                delayed = reply(q, 3)
            if i == 64:
                self.old.sendto(delayed, peer)
            self.old.sendto(reply(q), peer)
            self.assertEqual(self.client.recv(4096), reply(query(i)))

    def test_cache(self):
        self.start()
        hot = query(5, "hot.ruled.test")
        self.client.send(hot)
        q, peer = self.up.recvfrom(4096)
        self.up.sendto(reply(q), peer)
        self.assertEqual(self.client.recv(4096), reply(hot))
        for i in range(1024):
            self.client.send(query(i))
            self.old.recvfrom(4096)
        self.client.send(hot)
        with self.subTest("кэш не требует места"):
            self.assertEqual(self.client.recv(4096), reply(hot))
        self.client.send(query(1025))
        self.assertEqual(self.client.recv(4096), reply(query(1025), 2))

    def test_send_error(self):
        self.start()
        q = query(7, "fail.test")
        self.client.send(q)
        self.assertEqual(self.client.recv(4096), reply(q, 2))

    def test_answers(self):
        self.start()
        for name, server in (("x.test", self.old), ("x.ruled.test", self.up)):
            for kind in ("query", "qd", "opcode", "case", "type"):
                with self.subTest(name=name, kind=kind):
                    orig = query(10, kind + "." + name, qt=68 if kind == "type" else 1)
                    self.client.send(orig)
                    q, peer = server.recvfrom(4096)
                    a = bytearray(reply(q, 3))
                    if kind == "query":
                        a[2] &= 0x7f
                    if kind == "qd":
                        a[5] = 2
                    if kind == "opcode":
                        a[2] |= 8
                    if kind == "case":
                        a[13] = ord("C")
                        a[3] = 0x80
                    if kind == "type":
                        a[-3] = 100
                    server.sendto(a, peer)
                    if kind != "case":
                        server.sendto(reply(q), peer)
                    self.assertEqual(self.client.recv(4096), reply(orig))

    def test_cut(self):
        self.start()
        q = query(77)
        self.client.send(q)
        sent, peer = self.old.recvfrom(4096)
        self.old.sendto(reply(sent) + bytes(4500), peer)
        self.assertEqual(self.client.recv(8192), query(77, flags=0x8380))

    def test_binary(self):
        self.start()
        q = query(78, "My Printer.local")
        self.client.send(q)
        sent, peer = self.old.recvfrom(4096)
        self.old.sendto(reply(sent.replace(b"Printer", b"Scanner")), peer)
        self.old.sendto(reply(sent), peer)
        self.assertEqual(self.client.recv(4096), reply(q))

    def test_nxdomain(self):
        self.start()
        q = query(79, "tc.ruled.test", qt=65)
        self.client.send(q)
        sent, peer = self.up.recvfrom(4096)
        self.up.sendto(reply(sent, 3), peer)
        self.assertEqual(self.client.recv(4096), reply(q, 3))

    def test_cache_scope(self):
        self.start()
        for kind, flags, opt in (("do", 0x100, OPT), ("cd", 0x110, b""), ("rd", 0, b""),
                                 ("ecs", 0x100, OPT[:7] + bytes(2) + struct.pack("!HHHHBB", 8, 8, 4, 1, 0, 0))):
            with self.subTest(kind=kind):
                name = kind + ".ruled.test"
                self.client.send(query(41, name, flags, opt))
                sent, peer = self.up.recvfrom(4096)
                self.up.sendto(query(int.from_bytes(sent[:2], "big"), name, 0x8183), peer)
                self.assertEqual(self.client.recv(4096)[3] & 15, 3)
                original = query(42, name)
                self.client.send(original)
                sent, peer = self.up.recvfrom(4096)
                self.up.sendto(reply(sent), peer)
                self.assertEqual(self.client.recv(4096), reply(original))

    def test_orig_cache(self):
        self.start("--upstream-origdst", legacy=True)
        for i in (1, 2):
            q = query(i, "legacy.ruled.test")
            self.client.send(q)
            sent, peer = self.old.recvfrom(4096)
            self.old.sendto(reply(sent), peer)
            self.assertEqual(self.client.recv(4096), reply(q))

    def test_payload(self):
        self.start()
        q = query(44, "large.ruled.test")
        self.client.send(q)
        sent, peer = self.up.recvfrom(4096)
        answer = reply(sent)[:6] + struct.pack("!H", 32) + sent[8:]
        answer += struct.pack("!HHHIHI", 0xc00c, 1, 1, 120, 4, 0xc0000201) * 32
        self.up.sendto(answer, peer)
        self.assertEqual(self.client.recv(4096), query(44, "large.ruled.test", 0x8380))

    def test_report(self):
        self.start()
        for i in (1, 2):
            q = query(i, f"slow.{i}.ruled.test")
            self.client.send(q)
            self.assertEqual(self.client.recv(4096), reply(q, 2))
        end = time.monotonic() + 1
        while self.log.read_text().count("без ответа сверху 1 ") < 2:
            self.assertLess(time.monotonic(), end, self.log.read_text())
            time.sleep(.01)
        self.assertIn("slow.2.ruled.test через апстрим канала", self.log.read_text())

    def test_edns(self):
        self.start()
        # CD и DO возвращаются, AD и данные опции клиента — нет. RD выключен.
        opt = OPT[:-2] + struct.pack("!HHH", 6, 12, 2) + bytes(2)
        q = query(1234, "slow.MiXeD.ruled.test", 0x30, opt)
        self.client.send(q)
        self.assertEqual(self.client.recv(4096),
                         query(1234, "slow.MiXeD.ruled.test", 0x8092, OPT[:3] + b"\x10\0" + OPT[5:]))

    def test_tcp_reset(self):
        self.start()
        with socket.create_connection(self.dst, 3) as c:
            q = query(100, flags=0x110)
            c.sendall(struct.pack("!H", len(q)) + q)
            self.assertEqual(c.recv(2 + len(q), socket.MSG_WAITALL)[2:], query(100, flags=0x8192))

    def test_timeout(self):
        self.start()
        with socket.create_connection(self.dst, 3) as c:
            q = query(0x5678, "slow.ruled.test")
            c.sendall(struct.pack("!H", len(q)) + q)
            c.shutdown(socket.SHUT_WR)
            self.assertEqual(c.recv(2 + len(q), socket.MSG_WAITALL), struct.pack("!H", len(q)) + reply(q, 2))
            self.assertEqual(c.recv(1), b"")


if __name__ == "__main__":
    unittest.main()
