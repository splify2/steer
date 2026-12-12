"""Production package in fresh Linux namespaces; do not invoke directly."""

import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import subprocess as sp
import sys
import time
from warpbroker import wire

mode, fail, pkg, root, acceleration, scenario, *parent = sys.argv[1:]
if (
    os.getpid() != 1
    or len(parent) != 3
    or any(os.readlink("/proc/self/ns/" + k) == p for k, p in zip(("net", "mnt", "pid"), parent))
    or [n for _, n in socket.if_nameindex()] != ["lo"]
):
    sys.exit("refusing to alter non-isolated system")
pkg = Path(pkg)
root = Path(root)
work = Path("/run/warp-gate")
etc = Path("/etc/steer")
reg = etc / "warp"
sock = work / "ctl"
devs = {}
edge = ["ip", "netns", "exec", "peer"]
lan = ["ip", "netns", "exec", "lan"]
target = "203.0.113.7"


def run(*args, **kw):
    return sp.run(args, timeout=12, check=True, **kw)


def wait(what, fun, timeout=160):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        val = fun()
        if val:
            return val
        time.sleep(0.5)
    raise RuntimeError("timeout: " + what)


def net(ns, *args):
    run("ip", "-n", ns, *args)


def capture(*args, **kw):
    return run(*args, stdout=sp.PIPE, **kw).stdout


def setup():
    run("mount", "-t", "tmpfs", "tmpfs", "/run")
    work.mkdir(mode=0o700)
    os.chdir(work)
    os.umask(0o077)
    for name in ("net1", "awg", "warpbox"):
        dest = work / "plugins" / name
        shutil.copytree(root / "plugins" / name, dest)
        if (pkg / "plugins" / name).exists():
            shutil.copytree(pkg / "plugins" / name, dest, dirs_exist_ok=True)
        mf = dest / "plugin.json"
        mf.write_text(mf.read_text().replace("@VERSION@", (root / "VERSION").read_text().strip()))
    for path in [pkg / "steerd", *pkg.glob("libsteer*.so*")]:
        shutil.copy2(path, work / path.name)
    shutil.copy2(root / "tests/warp-netns-peer.py", work / "peer.py")
    # OpenSSL configuration is public system data; none of the host's network/Steer/CA config is used.
    shutil.copy2("/etc/ssl/openssl.cnf", "openssl.cnf")
    os.environ["OPENSSL_CONF"] = str(work / "openssl.cnf")
    for dest in ("/tmp", "/var", "/etc"):
        run("mount", "-t", "tmpfs", "tmpfs", dest)
    Path("/var/run").symlink_to("/run")
    Path("/etc/mtab").symlink_to("/proc/mounts")
    reg.mkdir(parents=True)
    run("mount", "-t", "sysfs", "-o", "ro", "sysfs", "/sys")
    if (
        mode == "awg"
        and not sp.run(["ip", "link", "add", "qa-awg", "type", "amneziawg"], capture_output=True).returncode
    ):
        run("ip", "link", "del", "qa-awg")
        sys.exit("WG fallback fixture requires a WireGuard-only kernel (no AmneziaWG module)")
    run("ip", "link", "set", "lo", "up")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    for name, dev, prefix in [("lan", "br-lan", "10.17.0"), ("peer", "wan", "192.0.2")]:
        run("ip", "netns", "add", name)
        run("ip", "link", "add", dev, "type", "veth", "peer", "name", "eth0", "netns", name)
        run("ip", "addr", "add", prefix + ".1/24", "dev", dev)
        run("ip", "link", "set", dev, "up")
        net(name, "addr", "add", prefix + ".2/24", "dev", "eth0")
        net(name, "link", "set", "eth0", "up")
        net(name, "link", "set", "lo", "up")
    for x in ("all", "default"):
        Path("/proc/sys/net/ipv4/conf/" + x + "/rp_filter").write_text("0")
    net("lan", "route", "add", "default", "via", "10.17.0.1")
    run("ip", "route", "add", "default", "via", "192.0.2.2")
    # The peer has NO default route; 1.1.1.1 is a loopback alias in this namespace ONLY.
    for addr in [target, "1.1.1.1"]:
        net("peer", "addr", "add", addr + "/32", "dev", "lo")
    net("peer", "route", "add", "10.17.0.0/24", "via", "192.0.2.1")
    assert not capture("ip", "-n", "peer", "route", "show", "default")
    Path("/etc/hosts").write_text(
        "127.0.0.1 localhost\n1.1.1.1 speed.cloudflare.com one.one.one.one api.cloudflareclient.com cloudflare-dns.com\n"
    )
    Path("/etc/nsswitch.conf").write_text("hosts: files\n")
    Path("/etc/resolv.conf").write_text("nameserver 127.0.0.1\n")
    ca = Path("/etc/ssl/certs/ca-certificates.crt")
    ca.parent.mkdir(parents=True)
    run(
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
        "/CN=Local gate CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-out",
        ca,
        "-keyout",
        "ca.key",
    )
    run(
        "openssl",
        "req",
        "-new",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-subj",
        "/CN=one.one.one.one",
        "-out",
        "leaf.csr",
        "-keyout",
        "leaf.key",
    )
    Path("ext").write_text(
        "subjectAltName=DNS:one.one.one.one,DNS:speed.cloudflare.com,DNS:cloudflare-dns.com,DNS:api.cloudflareclient.com\nbasicConstraints=CA:FALSE\n"
    )
    run(
        "openssl",
        "x509",
        "-req",
        "-in",
        "leaf.csr",
        "-CA",
        ca,
        "-CAkey",
        "ca.key",
        "-CAcreateserial",
        "-days",
        "1",
        "-extfile",
        "ext",
        "-out",
        "leaf.pem",
    )
    pin = base64.b64encode(
        capture("openssl", "pkey", "-in", "leaf.key", "-pubout", "-outform", "DER")
    ).decode()
    for i in [1, 2, 98] if mode == "awg" else [1, 2]:
        addr = "172.16.0." + str(i + 1)
        Path("country-" + addr).write_text("DE")
        port = str(2408 if i == 98 else 24420 + i)
        dev = "p" + str(i)
        client = capture("wg", "genkey")
        server = capture("wg", "genkey")
        pub = capture("wg", "pubkey", input=server).decode().strip()
        if i == 1:
            Path("server-public").write_text(pub)
        data = f"priv={client.decode().strip()}\npeer_pub={pub}\nv4={addr}\n"
        if mode == "masque":
            data += (
                "mq_priv="
                + base64.b64encode(secrets.token_bytes(32)).decode()
                + f"\nmq_peer={pin}\nmq_ep4=192.0.2.2\n"
            )
        else:
            net("peer", "link", "add", dev, "type", "wireguard")
            run(
                *edge,
                "wg",
                "set",
                dev,
                "listen-port",
                port,
                "private-key",
                "/dev/stdin",
                "peer",
                capture("wg", "pubkey", input=client).decode().strip(),
                "allowed-ips",
                addr + "/32",
                input=server,
            )
            net("peer", "link", "set", dev, "up")
            net("peer", "route", "add", addr + "/32", "dev", dev)
            if i == 98:
                # Local addresses on the peer with no default route. Enough distinct
                # pairs for the production AWG scan to finish on eligible peers.
                for prefix in (
                    "162.159.192",
                    "162.159.193",
                    "162.159.195",
                    "188.114.96",
                    "188.114.97",
                    "188.114.98",
                    "188.114.99",
                    "8.34.70",
                ):
                    net("peer", "addr", "add", prefix + ".1/32", "dev", "lo")
                # Проверенный профиль разведки при чтении не должен переписываться.
                (reg / "cf-scan.reg").write_text(data + "verified=1\n")
                continue
            (reg / f"cf-{i}.conf").write_text(
                f"[Interface]\nPrivateKey = {client.decode().strip()}\nAddress = {addr}/32\nMTU = 1280\n[Peer]\nPublicKey = {pub}\nEndpoint = 192.0.2.2:{port}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 5\n"
            )
        (reg / f"cf-{i}.reg").write_text(data)
    if mode == "masque":
        Path("country-172.16.0.99").write_text("DE")
        fixture = (reg / "cf-1.reg").read_text().splitlines()
        keys = dict(line.split("=", 1) for line in fixture)
        keys.update(
            priv=base64.b64encode(secrets.token_bytes(32)).decode(),
            mq_priv=base64.b64encode(secrets.token_bytes(32)).decode(),
            v4="172.16.0.99",
            verified="1",
        )
        (reg / "cf-scan.reg").write_text("".join(f"{k}={v}\n" for k, v in keys.items()))
    (etc / "targets").write_text(target + "/32\n")


def spec(order):
    repair = "mode: scheduled, delay_s: 1800" if scenario == "repair" else "mode: off"
    return f"""version: 2
lan: {{devices: [br-lan]}}
lists: {{targets: {{prefixes_file: /etc/steer/targets}}}}
outputs:
  cf: {{kind: warp, transport: {mode}, count: 2, pick: order, member_order: {order}, ipv6: off, on_fail: {fail}, geo_policy: enforce, exclude_countries: [RU], optimization: false, repair: {{{repair}}}}}
rules: [{{name: echo, to: targets, out: cf}}]
""".encode()


def status():
    r = wire(sock, "warp-status cf")
    assert not r.get("error"), r
    j = json.loads(r["stdout"])
    assert j["ok"], j
    return j


def selected(slot):
    j = status()
    return j if j["selected"] == slot and (slot or j["phase"] == "failed") else None


def lookup():
    st = json.loads(wire(sock, "helper cf")["stdout"])
    pid = next(
        (
            p
            for p in Path("/proc").glob("[0-9]*")
            if (p / "exe").is_symlink()
            and (p / "exe").resolve() == work / "plugins/warpbox/bin/warpbox"
            and b"warp\x00cf\x00" in (p / "cmdline").read_bytes()
        ),
        None,
    )
    assert pid, st
    return (
        pid.name,
        [(r["device"], socket.if_nametoindex(r["device"])) for r in status()["members"]],
        [
            (p.name, hashlib.sha256(p.read_bytes()).digest())
            for p in sorted(reg.iterdir())
            if p.suffix in (".conf", ".reg", ".pin", ".point")
        ],
    )


client = """import socket,sys
s=socket.create_connection(('203.0.113.7',8080),3); f=s.makefile('rb');s.settimeout(4)
for line in sys.stdin.buffer: s.sendall(line); print(f.readline().decode().strip(),flush=True)
"""


def flow():
    return sp.Popen([*lan, sys.executable, "-u", "-c", client], stdin=sp.PIPE, stdout=sp.PIPE)


def echo(p):
    p.stdin.write(b"ping\n")
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 6)[0]
    return p.stdout.readline().decode().strip()


def once():
    with flow() as p:
        try:
            return echo(p)
        finally:
            p.stdin.close()


def check():
    wait("control socket", sock.is_socket)
    first = wait(
        "both members healthy", lambda: (j if (j := selected(1)) and j["phase"] == "ready" else None)
    )
    assert first["in_use"]
    ids = lookup()
    assert ids[1][0] != ids[1][1]
    # The kernel still checks SO_PEERCRED even when an unprivileged peer can open the socket.
    work.chmod(0o711)
    sock.chmod(0o666)
    code = (
        "import socket;s=socket.socket(socket.AF_UNIX);s.connect("
        + repr(str(sock))
        + ');s.sendall(b"warp-caps\\n");print(s.recv(4096).decode())'
    )
    assert (
        json.loads(capture(sys.executable, "-c", code, user=65534, group=65534, extra_groups=()))["error"]
        == "denied"
    )
    work.chmod(0o700)
    sock.chmod(0o600)
    if acceleration == "offload":
        names = ", ".join('"' + v + '"' for v in ["br-lan", "wan", *[d for d, _ in ids[1]]])
        run(
            "nft",
            "-f",
            "-",
            input=(
                "table inet gate { flowtable ft { hook ingress priority 0; devices = { " + names + " }; }\n"
                "chain forwarding { type filter hook forward priority 0; policy accept; ct state established meta l4proto tcp flow add @ft; } }\n"
            ).encode(),
        )
    with flow() as old:
        try:
            assert echo(old) == "172.16.0.2 ping"
            rid = secrets.token_hex(16)
            b = json.dumps(
                dict(action="scan", request_id=rid, config_rev=first["config_rev"], member=2)
            ).encode()

            def enqueue_scan():
                j = json.loads(wire(sock, f"warp-action cf {len(b)}", b)["stdout"])
                if j.get("error", {}).get("code") == "busy":
                    return None
                assert j.get("job_id") == rid, j
                return j

            wait("scan accepted", enqueue_scan)

            def complete():
                assert echo(old) == "172.16.0.2 ping"
                j = json.loads(wire(sock, "warp-job cf " + rid)["stdout"])
                return j if j["state"] not in ("running", "queued") else None

            j = wait("scan terminal", complete, 315)
            assert lookup() == ids and j["scan"], j
            assert j["state"] == "succeeded" and j["scan"]["points"][0]["candidate_id"], j
            assert j["scan"]["points"][0]["seen_country"] == "DE", j
            # Keep slot 1's established LAN flow open throughout targeted restart.
            held = {
                p: p.read_bytes()
                for p in (etc / "warp").glob("cf-*.*")
                if p.suffix in (".conf", ".reg", ".pin")
            }
            rid = secrets.token_hex(16)
            b = json.dumps(
                dict(action="restart", request_id=rid, config_rev=first["config_rev"], member=2)
            ).encode()
            device = ids[1][1][0]

            def handshake():
                return max(
                    int(v.split()[1])
                    for v in capture("wg", "show", device, "latest-handshakes").decode().splitlines()
                )

            prev = handshake() if mode == "awg" else first["members"][1]["generation"]
            wait("restart accepted", enqueue_scan)
            j = wait("restart verified", complete, 75)
            assert (
                j["state"] == "succeeded"
                and j["results"][0]["old_endpoint"] == j["results"][0]["new_endpoint"]
            ), j
            assert all(p.read_bytes() == v for p, v in held.items()) and lookup() == ids
            if mode == "awg":
                assert handshake() > prev
            else:
                wait(
                    "new CONNECT generation",
                    lambda: (j := selected(1)) and (j["members"][1]["generation"] or 0) > prev,
                )
            data = spec([2, 1])
            ack = wire(sock, f"apply {len(data)}", data)
            assert ack.get("applied"), ack
            second = wait("select reordered slot", lambda: selected(2))
            assert first["config_rev"] != second["config_rev"] and second["order"] == [2, 1]
            assert lookup() == ids and echo(old) == "172.16.0.2 ping" and once() == "172.16.0.3 ping"
            rid = secrets.token_hex(16)

            def reset(rev):
                b = json.dumps(
                    dict(request_id=rid, member="all", config_rev=rev, action="repair_reset")
                ).encode()
                return json.loads(wire(sock, f"warp-action cf {len(b)}", b)["stdout"])

            saved = (etc / "spec.yaml").read_bytes()
            (etc / "spec.yaml").write_bytes(saved + b"\n# saved only\n")
            try:
                assert reset(second["config_rev"])["error"]["code"] == "not_applied"
            finally:
                (etc / "spec.yaml").write_bytes(saved)
            assert reset(first["config_rev"])["error"]["code"] == "stale_revision"
            assert reset(second["config_rev"])["job_id"] == rid
            result = json.loads(wire(sock, "warp-job cf " + rid)["stdout"])
            assert result["state"] == "succeeded" and reset(second["config_rev"]) == result
        finally:
            old.stdin.close()
    # Change an unrelated output while accepting a request. Effects are local, and the
    # output revision (rather than the file fingerprint) is the action precondition.
    from concurrent.futures import ThreadPoolExecutor

    unrelated = spec([2, 1]).replace(b"outputs:\n", b"outputs:\n  passive: {kind: interface, device: wan}\n")
    rid = secrets.token_hex(16)
    with ThreadPoolExecutor(2) as pool:
        job = pool.submit(reset, second["config_rev"])
        upd = pool.submit(wire, sock, f"apply {len(unrelated)}", unrelated)
        assert upd.result()["applied"] and job.result()["job_id"] == rid
    assert status()["config_rev"] == second["config_rev"] and lookup() == ids
    # A transport outage and a country change are distinct faults.
    port = next(r["endpoint"]["port"] for r in second["members"] if r["member"] == 2)
    run(
        *edge,
        "nft",
        "-f",
        "-",
        input=f"table inet loss {{ chain in {{ type filter hook input priority -100; udp dport {port} drop; }} }}\n".encode(),
    )
    wait("transport failover", lambda: selected(1))
    assert once() == "172.16.0.2 ping"
    run(*edge, "nft", "delete", "table", "inet", "loss")
    wait("transport failback", lambda: selected(2))
    with flow() as forbidden:
        try:
            for _ in range(8):
                assert echo(forbidden) == "172.16.0.3 ping"
            if acceleration == "offload":
                entries = capture("conntrack", "-L", "-p", "tcp", stderr=sp.DEVNULL)
                assert b"OFFLOAD" in entries, "no offloaded test flow observed"
            Path("country-172.16.0.3").write_text("RU")
            wait("geo rejection despite working ICMP", lambda: selected(1))
            assert once() == "172.16.0.2 ping"
            try:
                reply = echo(forbidden)
            except (BrokenPipeError, OSError):
                reply = ""
            assert reply != "172.16.0.3 ping", "existing flow escaped strict rejection"
        finally:
            forbidden.stdin.close()
    run("ping", "-I", ids[1][1][0], "-c", "1", "-W", "3", "1.1.1.1")
    Path("country-172.16.0.2").write_text("RU")
    wait("all forbidden", lambda: selected(None))
    if fail == "direct":
        assert once() in ("10.17.0.2 ping", "192.0.2.1 ping")
    else:
        probe = sp.run(
            [*lan, sys.executable, "-c", "import socket; socket.create_connection(('203.0.113.7',8080),2)"],
            timeout=4,
        )
        assert probe.returncode != 0
    Path("country-172.16.0.3").write_text("DE")
    wait("failback", lambda: selected(2))
    assert once() == "172.16.0.3 ping" and lookup() == ids


def operation(action, member, rev, pulse=lambda: None, **fields):
    rid = secrets.token_hex(16)
    body = json.dumps(dict(request_id=rid, config_rev=rev, action=action, member=member, **fields)).encode()

    def submit():
        r = json.loads(wire(sock, f"warp-action cf {len(body)}", body)["stdout"])
        if r.get("error", {}).get("code") == "busy":
            return None
        assert r.get("job_id") == rid, r
        return r

    wait("enqueue " + action, submit)

    def poll():
        pulse()
        j = json.loads(wire(sock, "warp-job cf " + rid)["stdout"])
        return j if j["state"] not in ("queued", "running") else None

    job = wait(action, poll, 920)
    assert submit() == job, "idempotent receipt"
    return job


def mutation_checks():
    wait("control", sock.is_socket)
    snap = wait("two live tunnels", lambda: (s if (s := selected(1)) and s["phase"] == "ready" else None))
    rev = snap["config_rev"]
    if scenario == "repair":
        # Real elapsed time, private origins only. No test clock in the release binary.
        Path("fake-provider").touch()
        original = [(reg / f"cf-{i}.reg").read_bytes() for i in [1, 2]]
        Path("country-172.16.0.2").write_text("RU")
        wait("strict failover to slot 2", lambda: selected(2))
        assert once() == "172.16.0.3 ping"
        Path("wan-down").touch()
        Path("country-172.16.0.3").write_text("RU")

        def fixes():
            return status()["repair"]["members"]

        def waiting():
            rows = fixes()
            return rows if all(x["next_attempt_at"] for x in rows) else None

        rows = wait("scheduled delays on both slots", waiting)
        assert all(x["attempts"] == 0 for x in rows)
        time.sleep(max(0, max(x["next_attempt_at"] for x in rows) - time.time() + 1))
        wait(
            "WAN failure pauses repair",
            lambda: all(x["reason"] == "wan_unavailable" and x["attempts"] == 0 for x in fixes()),
        )
        assert not Path("api-events").exists()
        j = operation("repair_reset", "all", rev)
        assert j["state"] == "succeeded", j
        Path("country-172.16.0.2").write_text("DE")
        Path("country-172.16.0.3").write_text("DE")
        Path("wan-down").unlink()
        wait(
            "failback and healthy samples",
            lambda: selected(1) and all(x["state"] == "idle" and x["attempts"] == 0 for x in fixes()),
            220,
        )
        assert any(e["code"] == "repair_reset" for e in status()["repair"]["events"])
        assert (
            original == [(reg / f"cf-{i}.reg").read_bytes() for i in [1, 2]]
            and not Path("api-events").exists()
        )
        print(
            "PASS scheduled repair: real first delay, failover despite WAN outage, no POST, reset and recovery"
        )
        return
    if scenario == "rotation":
        # Run on fresh namespaces with backup slot 1 first. The peer provisions p1 only.
        data = spec([2, 1])
        assert wire(sock, f"apply {len(data)}", data)["applied"]
        snap = wait("select 2", lambda: selected(2))
        rev = snap["config_rev"]
        Path("fake-provider").touch()
        Path("country-172.16.0.44").write_text("DE")
        before = [(reg / f"cf-{i}.reg").read_bytes() for i in [1, 2]]
        j = operation("rotate", "all", rev)
        assert j["state"] == "partial" and j["results"][0]["state"] == "changed", j
        row = j["results"][1]
        assert row["error"]["code"] == "rate_limited" and row["error"]["retry_after_s"] > 0, j
        assert before[0] != (reg / "cf-1.reg").read_bytes() and before[1] == (reg / "cf-2.reg").read_bytes()
        ops = ["POST", "enable"] + (["enroll"] if mode == "masque" else [])
        assert Path("api-events").read_text().split() == ops
        Path("provider-429").touch()
        time.sleep(row["error"]["retry_after_s"] + 1)
        j = operation("rotate", 2, rev)
        err = j["results"][0]["error"]
        assert err["code"] == "rate_limited" and err["retry_after_s"] >= 890, j
        assert (
            Path("api-events").read_text().split() == ops + ["POST"]
            and before[1] == (reg / "cf-2.reg").read_bytes()
        )
        print("PASS private provider: staged rotate, partial all, 429 without fallback")
        return
    with flow() as old:
        try:

            def pulse():
                assert echo(old) == "172.16.0.2 ping"

            j = operation("scan", 2, rev, pulse)
            pt = next(p for p in j["scan"]["points"] if p["candidate_id"])
            j = operation("apply_candidate", 2, rev, pulse, candidate_id=pt["candidate_id"], pin=True)
            if mode == "awg":
                # Probe uses p98's independent peer; target cannot handshake with that peer. ACK isn't connectivity.
                assert j["results"][0]["state"] == "rolled_back" and j["results"][0]["old_preserved"], j
            else:
                assert j["state"] == "succeeded", j
                j = operation("repick", 2, rev, pulse, strategy="repair")
                assert j["results"][0]["error"]["code"] == "pinned", j
                j = operation("unpin", 2, rev, pulse)
                assert j["state"] == "succeeded", j
            assert operation("restart", 2, rev, pulse)["state"] == "succeeded"
            # Lose the target device altogether; restore the same private configuration,
            # not a new account. No other namespace/device may be touched by the owner.
            pid, ifaces, files = lookup()
            dev, idx = ifaces[1]
            run("ip", "link", "del", dev)
            assert operation("restart", 2, rev, pulse)["state"] == "succeeded"
            after_pid, after_ifaces, after_files = lookup()
            assert after_pid == pid and after_files == files and after_ifaces[0] == ifaces[0]
            assert after_ifaces[1][0] == dev and after_ifaces[1][1] != idx
            pulse()
        finally:
            old.stdin.close()
    # Real unmarked WAN is available, but a marked dead underlay must not
    # reach that WAN, even to resolve names or check the cached scan identity.
    run("ping", "-I", "wan", "-c", "1", "-W", "2", "1.1.1.1")
    run("ip", "link", "add", "over-dead", "type", "dummy")
    run("ip", "addr", "add", "198.18.0.1/30", "dev", "over-dead")
    run("ip", "link", "set", "over-dead", "up")
    data = (
        spec([1, 2])
        .replace(b"outputs:\n", b"outputs:\n  carrier: {kind: interface, device: over-dead, on_fail: drop}\n")
        .replace(b"kind: warp,", b"kind: warp, over: carrier,")
    )
    assert wire(sock, f"apply {len(data)}", data)["applied"]

    def rerouted():
        s = status()
        return (
            s
            if s["config_rev"] != rev and all(r["endpoint"] and r["capabilities"] for r in s["members"])
            else None
        )

    guarded_rev = wait("new owner on blocked carrier", rerouted)["config_rev"]
    run(
        "nft",
        "-f",
        "-",
        input=b'table inet pathqa { chain out { type filter hook output priority 0; oifname "wan" ip daddr 1.1.1.1 tcp dport 443 counter; } }\n',
    )
    for a in ("scan", "rotate"):
        j = operation(a, 2, guarded_rev)
        assert j["results"][0]["error"]["code"] == "underlay_unavailable", j
    assert b"counter packets 0 bytes 0" in capture("nft", "list", "chain", "inet", "pathqa", "out")
    print("PASS private peer: scan, targeted switch/rollback and restart; neighbour TCP survived")


setup()
(etc / "spec.yaml").write_bytes(spec([1, 2]))
env = dict(
    os.environ,
    LD_LIBRARY_PATH=str(work),
    STEER_PLUGINS_ROOT=str(work / "plugins"),
    STEER_PLUGINS_ETC=str(etc / "plugins"),
    STEER_CTL_ENABLED="1",
)
with open("peer.log", "w") as peerlog, open("daemon.log", "w") as log:
    peer = sp.Popen([*edge, sys.executable, "-u", work / "peer.py", mode], stdout=peerlog, stderr=peerlog)
    try:
        wait(
            "private peer (install aioquic for MASQUE)",
            lambda: Path("peer-ready").exists() or peer.poll() is not None,
            10,
        )
        assert peer.poll() is None, Path("peer.log").read_text()
        daemon = sp.Popen(
            [
                work / "steerd",
                "daemon",
                "--watch",
                "--apply",
                "--supervise",
                "--socket",
                sock,
                "--state-dir",
                work / "state",
                "--spec",
                etc / "spec.yaml",
            ],
            env=env,
            stdout=log,
            stderr=log,
        )
        try:
            check() if scenario == "base" else mutation_checks()
        except BaseException:
            print(Path("daemon.log").read_text()[-6000:], file=sys.stderr)
            raise
        finally:
            daemon.terminate()
            daemon.wait(timeout=10)
    finally:
        peer.terminate()
        peer.wait(timeout=8)
print(
    "PASS",
    mode,
    fail,
    scenario,
)
