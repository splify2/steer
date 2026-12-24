"""MASQUE (tunnel:masque плагина proxy) к своему серверу на петле: без TUN, прав и регистрации WARP."""

import os
from pathlib import Path
import secrets
import select
import subprocess as sp
import sys
import tempfile

pkg = Path(sys.argv[1]).resolve()
root = Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as t:
    os.chdir(t)
    net = pkg / "plugins/net1/lib/libs2p-net.so.1"
    env = dict(os.environ, LD_LIBRARY_PATH=f"{net.parent}:{pkg}")
    objs = pkg / "obj/plug-proxy"
    objs = [objs / f"src_proto_proxy_{x}.c.o" for x in ("pxmasque", "pxmqx509")] + [objs / "src_lib_log.c.o"]
    for name in ("probe", "session"):
        sp.run(
            [
                "cc",
                "-I" + str(root / "src/proto/proxy"),
                root / f"tests/masque-{name}.c",
                *(["-Wl,--wrap=open,--wrap=if_nametoindex,--wrap=ioctl"] if name == "session" else []),
                *objs,
                net,
                *pkg.glob("libsteer*.so.*"),
                "-pthread",
                "-lm",
                "-o",
                name,
            ],
            check=True,
            env=env,
        )
    sp.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=private-test",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.pem",
        ],
        check=True,
        stderr=sp.DEVNULL,
    )
    spki = sp.check_output(["openssl", "pkey", "-in", "leaf.key", "-pubout", "-outform", "der"])
    key = secrets.token_bytes(32)
    with sp.Popen(
        [sys.executable, "-Bu", root / "tests/masque-peer.py", "probe"], stdout=sp.PIPE
    ) as peer:
        try:
            assert select.select([peer.stdout], [], [], 5)[0]
            port = str(int(peer.stdout.readline()))
            sp.run(["./probe", port], input=spki + key, check=True, env=env, timeout=8)
            sp.run(["./session", port], input=spki + key, check=True, env=env, timeout=15)
            assert sp.run(["./probe", port], input=bytes(len(spki)) + key, env=env, timeout=8).returncode == 1
        finally:
            peer.terminate()
print("MASQUE: local HTTP/3 CONNECT, SPKI pin, QUIC datagram echo and wrong-pin rejection OK")
