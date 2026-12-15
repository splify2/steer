"""Живой DNSD, апстрим на петле, клиент steer и управляющий сокет. Без прав на nft."""
import json
import os
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

CLI = Path(sys.argv.pop(1)).absolute()
ENGINE = CLI.with_name("steerd")
LOCAL = "127.0.0.1"
CHANNEL = "Видео & 50%"


class DnsMap(unittest.TestCase):
    def udp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(s.close)
        s.bind((LOCAL, 0))
        s.settimeout(3)
        return s

    def start(self, args, ready, **kw):
        p = subprocess.Popen(args, stderr=subprocess.PIPE, env=self.env, **kw)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.wait, timeout=5)
        self.addCleanup(p.terminate)
        end = time.monotonic() + 5
        while not ready.exists():
            if p.poll() is not None:
                self.fail(p.stderr.read().decode())
            self.assertLess(time.monotonic(), end, args)
            time.sleep(.01)

    def cli(self, *args, engine=ENGINE, code=0):
        p = subprocess.run([CLI, *args, "--spec", self.spec, "--state-dir", self.state],
                           env=dict(self.env, STEER_ENGINE=str(engine)), capture_output=True, timeout=5)
        self.assertEqual(p.returncode, code, (args, p.stdout, p.stderr))
        if code:
            self.assertEqual(p.stdout, b"")
            return p.stderr
        return p.stdout

    def page(self, *args):
        # Если тонкий клиент потеряет флаг или пойдёт мимо демона, exec не удастся.
        raw = self.cli("dns-map", *args, engine="/no/such/engine")
        self.assertLessEqual(len(raw), 16384)
        data = json.loads(raw)
        self.assertEqual(data["schema"], 1)
        self.assertTrue(data["running"])
        return data

    def ctl(self, command):
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(3)
            s.connect(str(self.sock))
            s.sendall(command + b"\n")
            with s.makefile("rb") as f:
                return json.loads(f.readline())

    def ask(self, name, ips, ttl=300):
        with self.udp() as client:
            qt = 28 if ":" in ips[0] else 1
            qname = b"".join(bytes([len(s)]) + s.encode() for s in name.split(".")) + b"\0"
            question = qname + struct.pack("!HH", qt, 1)
            q = struct.pack("!6H", 42, 256, 1, 0, 0, 0) + question
            client.sendto(q, self.addr)
            up, peer = self.up.recvfrom(1024)
            self.assertEqual(up[12:12 + len(question)], question)
            answer = struct.pack("!5H", 0x8180, 1, len(ips), 0, 0) + question
            for ip in ips:
                addr = socket.inet_pton(socket.AF_INET6 if qt == 28 else socket.AF_INET, ip)
                answer += struct.pack("!HHHIH", 0xc00c, qt, 1, ttl, len(addr)) + addr
            self.up.sendto(up[:2] + answer, peer)
            self.assertEqual(client.recv(4096), q[:2] + answer)

    def table(self, number, blob, accepted=1):
        self.control.sendall(blob)
        self.assertEqual(self.control.recv(9, socket.MSG_WAITALL), struct.pack("!QB", number, accepted))

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.sock, self.spec, self.state = root / "ctl.sock", root / "spec.json", root / "state"
        self.state.mkdir()
        self.env = dict(os.environ, STEER_SOCKET=str(self.sock), STEER_ERR_JSON="1",
                        STEER_CTL_ENABLED="0", STEER_NFT_INGRESS="1")
        names = root / "names.lst"
        names.write_text("real.test\n")
        self.cfg = {"version": 2, "lan": {"addr": ["127.0.0.0/8"]},
                    "outputs": {"vpn": {"kind": "interface", "device": "lo"}},
                    "lists": {"names": {"domains_file": str(names)}},
                    "rules": [{"name": CHANNEL, "to": "names", "resolve": "realip", "out": "vpn"}]}
        self.spec.write_text(json.dumps(self.cfg, ensure_ascii=False))
        self.up = self.udp()
        with self.udp() as probe:
            self.addr = probe.getsockname()
        self.private = self.state / "dns-map.sock"
        # Даже под root резолвер стенда не должен иметь возможности менять наборы хоста.
        self.dnsd = [ENGINE, "dnsd", "--state-dir", self.state, "--listen-port", str(self.addr[1]),
                     "--upstream-port", str(self.up.getsockname()[1])]
        if int(Path("/proc/self/status").read_text().split("CapEff:")[1].split()[0], 16) & (1 << 12):
            self.dnsd[:0] = ["setpriv", "--bounding-set=-net_admin"]

    def daemon(self):
        self.start([ENGINE, "daemon", "--socket", self.sock, "--spec", self.spec,
                    "--state-dir", self.state, "--allow-uid", str(os.geteuid())], self.sock)

    def test_standalone_disabled(self):
        self.cfg["dns"] = {"export_map": False}
        self.spec.write_text(json.dumps(self.cfg))
        self.start([*self.dnsd, "--spec", self.spec], self.private)
        self.ask("one.real.test", ["192.0.2.1"])
        self.assertIn(b"dnsmap.disabled", self.cli("dns-map", code=1))
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as s:
            s.settimeout(3)
            s.connect(str(self.private))
            s.sendall(b"limit=1\n")
            self.assertEqual(s.recv(16384), b"disabled\n")

    def test_daemon_disabled(self):
        # Демон уже прочитал запрет, пока DNSD ещё работает с прежней спекой.
        self.start([*self.dnsd, "--spec", self.spec], self.private)
        self.ask("one.real.test", ["192.0.2.1"])
        self.assertEqual(len(json.loads(self.cli("dns-map"))["entries"]), 1)
        self.cfg["dns"] = {"export_map": False}
        self.spec.write_text(json.dumps(self.cfg))
        self.daemon()
        r = self.ctl(b"dns-map")
        self.assertEqual((r["code"], r["ecode"], r["stdout"]), (1, "dnsmap.disabled", ""))

    def test_many_pages(self):
        # Вторая страница редкого фильтра и переходы по границе байт без пропусков.
        names = [f"{i}." + "x" * 63 + ".test" for i in range(300)]
        names[-1] = "узел.test"
        (self.state / "fakeip.state").write_text("".join(
            f"{name}\t198.18.{i // 250}.{i % 250 + 1}\t192.0.2.1\n" for i, name in enumerate(names)))
        self.daemon()
        self.start([*self.dnsd, "--spec", self.spec], self.private)
        empty = self.page("--name", names[-1])
        self.assertEqual(empty["entries"], [])
        self.assertIsInstance(empty["next"], str)
        tail = self.page("--name", names[-1], "--cursor", empty["next"])
        self.assertEqual([e["name"] for e in tail["entries"]], names[-1:])
        self.assertIsNone(tail["next"])
        seen, cursor = [], None
        for _ in range(15):
            page = self.page("--limit", "128", *(["--cursor", cursor] if cursor else []))
            self.assertLess(len(page["entries"]), 128)
            seen.extend(e["name"] for e in page["entries"])
            cursor = page["next"]
            if cursor is None:
                break
        self.assertIsNone(cursor)
        self.assertCountEqual(seen, names)

    def test_map(self):
        original = self.cli("dnsd-table")
        self.assertEqual(original.splitlines()[0], b"1")
        self.daemon()
        self.assertEqual(json.loads(self.cli("dns-map")),
                         {"schema": 1, "running": False, "entries": [], "next": None})
        for arg in (b"limit=0", b"limit=129", b"ip=xyz", b"name=%00", b"name=%",
                    b"channel=x%0A", b"cursor=f-1", b"cursor=r18446744073709551616",
                    b"ip=::&ip=::1", b"file=/tmp/x"):
            self.assertEqual(self.ctl(b"dns-map " + arg)["error"], "bad-request", arg)
        self.cli("dns-map", "--ip", "invalid", code=2)

        # Сохранённая подмена доступна и при недоступном netlink. Файл после загрузки
        # убираем, чтобы отличить чтение памяти от повторного разбора файла.
        state = self.state / "fakeip.state"
        state.write_text("pair.test\t198.18.0.5\t192.0.2.1\t2001:db8::5\n"
                         "v6.test\t198.18.0.6\t-\t2001:db8::6\n"
                         "unused.test\t198.18.0.7\n")
        self.control, child = socket.socketpair()
        self.control.settimeout(4)
        self.addCleanup(self.control.close)
        private = self.private
        with child:
            fd = child.fileno()
            self.control.sendall(original)
            self.start([*self.dnsd, "--table-fd", str(fd)], private, pass_fds=(fd,))
        self.assertEqual(self.control.recv(9, socket.MSG_WAITALL), struct.pack("!QB", 1, 1))
        self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
        self.assertEqual(len(self.page()["entries"]), 3)
        state.unlink()

        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as idle, \
                socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as slow:
            idle.connect(str(private))
            slow.connect(str(private))
            slow.sendall(b"limit=128\n")  # ответа не читаем
            self.ask("One.Real.Test", ["192.0.2.1", "192.0.2.2"])
            self.ask("one.real.test", ["2001:db8::1"])
            self.ask("two.real.test", ["192.0.2.1"])
            self.ask("other.test", ["192.0.2.3"])
            self.assertEqual(len(self.page("--channel", CHANNEL)["entries"]), 4)

        entries = []
        cursor = None
        for _ in range(10):
            page = self.page("--limit", "1", *(["--cursor", cursor] if cursor else []))
            self.assertLessEqual(len(page["entries"]), 1)
            entries.extend(page["entries"])
            cursor = page["next"]
            if cursor is None:
                break
        self.assertIsNone(cursor)
        self.assertEqual(len(entries), 7)
        real = [e for e in entries if e["source"] == "real-ip"]
        self.assertEqual({(e["name"], e["ip"]) for e in real}, {
            ("one.real.test", "192.0.2.1"), ("one.real.test", "192.0.2.2"),
            ("one.real.test", "2001:db8::1"), ("two.real.test", "192.0.2.1")})
        for e in real:
            self.assertTrue(0 < e["ttl"] <= 300)
            self.assertEqual((e["channel"], e["out"], e["backend"]), (CHANNEL, "vpn", None))
        fake = [e for e in entries if e["source"] == "fake-ip"]
        self.assertEqual([(e["family"], e["ip"], e["backend"], e["ttl"]) for e in fake], [
            (4, "198.18.0.5", "192.0.2.1", None), (6, "fdfe:dcba:9876::c612:5", "2001:db8::5", None),
            (6, "fdfe:dcba:9876::c612:6", "2001:db8::6", None)])
        self.assertEqual(len(self.page("--ip", "192.0.2.1")["entries"]), 3)
        self.assertEqual(self.page("--ip", "198.18.0.5")["entries"], fake[:1])
        match, = self.page("--ip", "2001:DB8:0::1", "--name", "ONE.REAL.TEST.", "--channel", CHANNEL)["entries"]
        self.assertEqual(match["family"], 6)
        self.assertEqual(self.page("--ip", "192.0.2.2", "--name", "two.real.test")["entries"], [])
        self.assertEqual(self.page("--channel", "x&limit=1")["entries"], [])
        self.assertFalse(state.exists())
        self.ask("brief.real.test", ["192.0.2.9"], ttl=1)
        time.sleep(1.1)
        self.assertEqual(self.page("--name", "brief.real.test")["entries"], [])
        self.assertLess(self.page("--name", "two.real.test")["entries"][0]["ttl"], 300)

        # Горячая замена. У демона всё ещё разрешено, запрещает сам DNSD.
        self.cfg["dns"] = {"export_map": False}
        self.spec.write_text(json.dumps(self.cfg))
        converted = subprocess.check_output([CLI, "spec", "convert", "--json", "--spec", self.spec], env=self.env)
        self.assertFalse(json.loads(converted)["dns"]["export_map"])
        disabled = self.cli("dnsd-table")
        self.assertTrue(disabled.splitlines()[0].endswith(b" 0 0"))
        self.table(2, disabled)
        self.table(3, f"1\ns|bad|0|4|bad|{self.state}/missing\n".encode(), accepted=2)
        r = self.ctl(b"dns-map")
        self.assertEqual((r["code"], r["ecode"], r["stdout"]), (1, "dnsmap.disabled", ""))
        self.assertIn(b"dnsmap.disabled", self.cli("dns-map", code=1))
        p = subprocess.run([ENGINE, "dns-map", "--state-dir", self.state], capture_output=True, timeout=3)
        self.assertEqual((p.returncode, p.stdout), (1, b""))
        self.ask("new.real.test", ["192.0.2.7"])
        self.assertTrue(json.loads(self.cli("dns-log"))["running"])
        self.table(4, original)
        self.assertEqual(self.page("--name", "new.real.test")["entries"][0]["ip"], "192.0.2.7")


if __name__ == "__main__":
    unittest.main()
