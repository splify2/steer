#!/usr/bin/env python3
"""Exercise the real legacy Hysteria2 response callback with explicit dependencies."""
import argparse
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
p = argparse.ArgumentParser()
p.add_argument("--wolfssl-library", required=True)
p.add_argument("--ngtcp2-library", required=True)
p.add_argument("--sanitize", action="store_true")
p.add_argument("--fin", action="store_true", help="also test FIN retransmission with a server-enabled archive")
a = p.parse_args()
libraries = [Path(a.ngtcp2_library).resolve(), Path(a.wolfssl_library).resolve()]
flags = []
for library in libraries:
    flags += shlex.split(Path(str(library) + ".cflags").read_text())
includes = ["-I" + str(path) for path in (root / "src").rglob("*") if path.is_dir()]
cc = shlex.split(os.environ.get("CC", "cc"))
checks = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-fno-omit-frame-pointer"] if a.sanitize else []
with tempfile.TemporaryDirectory(prefix="steer-hy2-response-") as directory:
    if a.fin and "-DSTEER_WOLFSSL_SERVER" not in flags:
        p.error("--fin requires a wolfSSL archive built with STEER_WOLFSSL_SERVER")
    for test in ("hy2respmatch", "hy2finmatch") if a.fin else ("hy2respmatch",):
        binary = str(Path(directory) / test)
        backend = ["-DQC_WITH_SERVER"] if test == "hy2finmatch" else []
        command = cc + ["-O1", "-g", "-Wall", "-Wextra", "-Werror", "-ffunction-sections", "-fdata-sections",
            "-DSTEER_HY2_RESPONSE_TEST"] + backend + checks + includes + flags + ["-UNDEBUG", "tests/" + test + ".c",
            "src/proto/hysteria2/hy2conn.c", "src/proto/hysteria2/hy2wire.c", *["src/proto/quic/" + n + ".c" for n in ("quic", "qcssl", "qccrypto")],
            "src/proto/tls/tlsc.c", "src/proto/tls/tlsroots.c", *(["tests/qcssl_server.c"] if test == "hy2finmatch" else []), "src/lib/scrypto.c", *sorted(map(str, Path("src/crypt").glob("cr_*.c")))] + list(map(str, libraries)) + ["-Wl,--gc-sections", "-pthread", "-lm", "-o", binary]
        subprocess.run(command, cwd=root, check=True, timeout=180)
        subprocess.run([binary], cwd=root, check=True, timeout=90)
