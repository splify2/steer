#!/usr/bin/env python3
"""Use the native probe over plain TCP. The local fixture answers both targets;
no Internet route, TUN, privileges or third-party server is needed."""
import select
import socket
import subprocess
import sys
from pathlib import Path


def scenario(binary, replies, expected):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(4)
        # A numeric loopback address in a subscription is rejected by design.
        url = (f"vless://00000000-0000-4000-8000-000000000001@localhost:"
               f"{listener.getsockname()[1]}?type=tcp&security=none")
        with subprocess.Popen([binary, "probe", url, "1"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                for pos, reply in enumerate(replies):
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(3)
                        request = bytearray()
                        while b"\r\n\r\n" not in request:
                            chunk = conn.recv(1024)
                            assert chunk and len(request) + len(chunk) <= 4096
                            request.extend(chunk)
                        target = ("1.1.1.1", "8.8.8.8")[pos]
                        assert f"Host: {target}\r\n".encode() in request
                        conn.sendall(b"\0\0")
                        if reply:
                            # Until the first target byte the peer must stay
                            # connected; EOF here is premature probe success.
                            assert not select.select([conn], [], [], .15)[0], "early probe close"
                            conn.sendall(b"H")
                out, err = proc.communicate(timeout=4)
                assert proc.returncode == expected, (proc.returncode, out, err)
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    probe = Path(sys.argv[1]).resolve()
    scenario(probe, [True], 0)
    scenario(probe, [False, True], 0)
    scenario(probe, [False, False], 1)
    print("VLESS TCP probe: delayed payload, fallback target, two header-only refusals passed")
