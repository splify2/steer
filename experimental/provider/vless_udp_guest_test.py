#!/usr/bin/env python3
"""Check command 2 from Xray on UDP 443 inside a guest without NICs or disks."""
import argparse
import hashlib
from pathlib import Path
import socket
import tempfile
import threading

from socks_loopback_test import host
from socks_provider_test import V4, associate, exchange
from vless_inbound_xray_test import ENV, XRAY_SHA256, client

INIT = """
if /usr/bin/python3 -B -S -u /vless_udp_guest_test.py --guest
then echo VLESS-UDP-PASS
else echo GUEST-FAIL
fi
"""


def check(binary, ca=None):
    env = dict(ENV, STEER_LAB_XUDP="0")
    if ca:
        env.update(STEER_LAB_CERT="/leaf.pem", STEER_LAB_KEY="/leaf.key")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target, host(binary, extra_env=env) as port:
        target.bind((V4, 443))
        target.settimeout(8)
        seen = []

        def replies():
            for _ in range(2):
                payload, addr = target.recvfrom(1024)
                seen.append(payload)
                target.sendto(payload, addr)

        with client("/xray", port, ca=ca) as proxy, associate(proxy) as (_, udp, relay):
            responder = threading.Thread(target=replies, daemon=True)
            responder.start()
            udp.settimeout(8)
            exchange(udp, relay, V4, 443, b"one")
            exchange(udp, relay, V4, 443, b"two")
            responder.join(timeout=8)
            assert seen == [b"one", b"two"]
    print(binary, "Xray -> VLESS command 2 -> UDP 443 passed with mux disabled")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true")
    for option in ("kernel", "plain", "tls", "xray"):
        parser.add_argument("--" + option, type=Path)
    args = parser.parse_args()
    if args.guest:
        check("/plain")
        check("/tls", Path("/good.pem"))
        return
    import linux_test_guest
    from named_tls_xray_test import certs

    if not all((args.kernel, args.xray, args.plain, args.tls)):
        parser.error("set --kernel, --xray, --plain and --tls")
    if hashlib.sha256(args.xray.read_bytes()).hexdigest() != XRAY_SHA256:
        parser.error("requires pinned Xray 26.11.9 Linux amd64")
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        certs(root)
        files = {f: root / f for f in ("good.pem", "leaf.pem", "leaf.key")}
        files["xray"] = args.xray
        archive = linux_test_guest.initramfs(
            root, INIT, ("vless_udp_guest_test", "vless_inbound_xray_test",
                         "socks_provider_test", "vless_loopback_test", "socks_loopback_test"),
            {"plain": args.plain, "tls": args.tls}, static=files)
        linux_test_guest.boot(args.kernel, archive, "VLESS-UDP-PASS")


if __name__ == "__main__":
    main()
