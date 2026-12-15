"""Проверки счётчиков и конвейера утилит DNS на петле."""
import socket
import struct
import subprocess
import sys
import tempfile
import unittest

LOAD, TOOL = sys.argv[1:3]
del sys.argv[1:3]
LOCAL = "127.0.0.1"


class DnsTools(unittest.TestCase):
    def run_load(self, names, duplicate):
        with tempfile.NamedTemporaryFile() as f, socket.socket(type=socket.SOCK_DGRAM) as srv:
            f.write(names.encode())
            f.flush()
            srv.bind((LOCAL, 0))
            srv.settimeout(1)
            args = [LOAD, "-p", str(srv.getsockname()[1]), "-f", f.name, "-n", "2", "-t", "300"]
            with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
                for _ in range(2):
                    q, peer = srv.recvfrom(1024)
                    a = q[:2] + b"\x81\x80" + q[4:]
                    srv.sendto(a, peer)
                    if duplicate:
                        srv.sendto(a, peer)
                        break
                out, _ = proc.communicate(timeout=2)
                return proc.returncode, out

    def test_names(self):
        code, out = self.run_load("bad..test\nvalid.test\n", False)
        self.assertEqual(code, 0)
        self.assertIn("отправлено 2, получено 2, потеряно 0", out)

    def test_duplicate(self):
        code, out = self.run_load("first.test\nsecond.test\n", True)
        self.assertEqual(code, 1)
        self.assertIn("отправлено 2, получено 1, потеряно 1", out)

    def test_udp(self):
        with socket.socket(type=socket.SOCK_DGRAM) as srv:
            srv.bind((LOCAL, 0))
            srv.settimeout(2)
            args = [TOOL, "ask", LOCAL, str(srv.getsockname()[1]), "one.test"]
            with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
                q, peer = srv.recvfrom(1024)
                srv.sendto(q[:2] + b"\x81\x82", peer)
                self.assertEqual(proc.communicate(timeout=2)[0], "timeout\n")

    def test_pipeline(self):
        name = ".".join("a" * n for n in (63, 63, 63, 61))
        with socket.create_server((LOCAL, 0)) as srv:
            srv.settimeout(2)
            args = [TOOL, "asktcp", LOCAL, str(srv.getsockname()[1])] + [name] * 16
            with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
                with srv.accept()[0] as c:
                    c.settimeout(2)
                    frames = []
                    for i in range(16):
                        n, = struct.unpack("!H", c.recv(2, socket.MSG_WAITALL))
                        self.assertEqual(n, 271)
                        q = c.recv(n, socket.MSG_WAITALL)
                        self.assertEqual(q[:2], bytes([0x43, i]))
                        frames.append(struct.pack("!H", n) + q[:2] + b"\x81\x83" + q[4:])
                    c.sendall(b"".join(reversed(frames)))
                self.assertEqual(proc.communicate(timeout=2)[0], "rcode3\n" * 16)

    def test_tcp(self):
        # Короткий кадр не завершает ожидание ответом с несуществующим rcode.
        with socket.create_server((LOCAL, 0)) as srv:
            srv.settimeout(2)
            args = [TOOL, "asktcp", LOCAL, str(srv.getsockname()[1]), "one.test", "two.test"]
            with subprocess.Popen(args, stdout=subprocess.PIPE, text=True) as proc:
                with srv.accept()[0] as c:
                    c.settimeout(2)
                    for i in range(2):
                        n, = struct.unpack("!H", c.recv(2, socket.MSG_WAITALL))
                        q = c.recv(n, socket.MSG_WAITALL)
                        self.assertEqual(q[:2], bytes([0x43, i]))
                    c.sendall(b"\0\4\x43\0\x81\x82")
                self.assertEqual(proc.communicate(timeout=2)[0], "timeout\ntimeout\n")


if __name__ == "__main__":
    unittest.main()
