"""Exercise the real daemon, command manifest and socket. Never applies or supervises."""

from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time


def wire(sock, line, body=b""):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(8)
        s.connect(str(sock))
        s.sendall(line.encode() + b"\n" + body)
        s.shutdown(socket.SHUT_WR)
        with s.makefile("rb") as f:
            return json.loads(f.readline())


def main():
    build = Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        t = Path(tmp)
        sock = t / "ctl"
        (t / "state").mkdir()
        (t / "etc").mkdir()
        (t / "lists").mkdir()
        spec = t / "spec.yaml"
        spec.write_text(
            "version: 2\noutputs:\n  cf: {kind: warp, count: 2, pick: order, member_order: [2,1]}\nrules: []\n"
        )
        sp.run(["sh", "tests/plugroot.sh", t / "plugins", build], check=True)
        helper = t / "plugins/warpbox/bin/warpbox"
        helper.unlink()
        helper.symlink_to(build / "warpcontrol")
        env = dict(
            os.environ,
            STEER_PLUGINS_ROOT=str(t / "plugins"),
            STEER_PLUGIN_SEED=str(t / "none"),
            STEER_PLUGINS_ETC=str(t / "etc"),
            STEER_CTL_ENABLED="0",
        )
        schema = json.loads(sp.check_output([build / "steerd", "spec-schema", "--json"], env=env))
        keys = schema["properties"]["outputs"]["additionalProperties"]["x-variants"]["warp"]["properties"]
        assert keys["source"]["enum"] == ["managed"] and keys["repair"]["properties"]["mode"]["enum"] == [
            "legacy",
            "off",
            "scheduled",
        ]
        assert keys["interval"]["x-when"] == {"pick": ["latency"]} and keys["member_order"]["uniqueItems"]
        preset = dict(
            source="managed",
            transport="awg",
            pick="order",
            count=3,
            member_order=[3, 1, 2],
            exclude_countries=["ru"],
            geo_policy="enforce",
            optimization=False,
            repair={"mode": "off"},
        )

        def plan(options, valid):
            spec.write_text(
                json.dumps({"version": 2, "outputs": {"cf": {"kind": "warp", **options}}, "rules": []})
            )
            r = sp.run(
                [build / "steerd", "apply-plan", "--spec", spec, "--state-dir", t / "state", "--nftc", "0"],
                env=env,
                capture_output=True,
                timeout=10,
            )
            assert (r.returncode == 0) == valid, (options, r.returncode, r.stderr)

        for options in (
            {},
            preset,
            dict(preset, count=2, member_order=[2, 1]),
            preset,
            dict(preset, pick="latency"),
            dict(preset, repair={"mode": "legacy", "delay_s": 900}),
            dict(preset, repair={"mode": "scheduled", "delay_s": 300}),
            dict(preset, repair={"mode": "scheduled", "delay_s": 1800, "rotate_from": None}),
        ):
            plan(options, True)
        for options in (
            {"source": "imported"},
            {"count": 256},
            {"count": 255},
            {"repair": {"mode": "scheduled"}},
            {"repair": {"mode": "legacy", "delay_s": 0}},
            {"repair": {"mode": "off", "delay_s": 300}},
            {"repair": {"mode": "off", "max_attempts": 3}},
            dict(preset, member_order=[1, 1, 2]),
            dict(preset, countries="RU"),
        ):
            plan(options, False)
        # An offline projection of the actual {conf} produced by the kernel for the
        # legacy command. The fixture prints that document; no scanner is linked.
        for transport in ("awg", "masque"):
            snapshots = []
            for order in ("1,2", "2,1"):
                spec.write_text(
                    f"version: 2\noutputs:\n  cf: {{kind: warp, transport: {transport}, count: 2, pick: order, member_order: [{order}]}}\nrules: []\n"
                )
                sp.run(
                    [
                        build / "steerd",
                        "apply-plan",
                        "--spec",
                        spec,
                        "--state-dir",
                        t / "state",
                        "--nftc",
                        "0",
                    ],
                    env=env,
                    check=True,
                    stdout=sp.DEVNULL,
                )
                result = sp.check_output(
                    [build / "steerd", "warp-scan", "cf", "--spec", spec, "--state-dir", t / "state"], env=env
                )
                snapshots.append(result)
            assert snapshots[0] == snapshots[1], (transport, "{conf} changed")
            j = json.loads(snapshots[0])["output"]
            assert [m["name"] for m in j["members"]] == ["cf.1", "cf.2"]
            assert "member_order" not in j["keys"] and j["device"] == j["members"][0]["device"]
        cmd = [
            build / "steerd",
            "daemon",
            "--socket",
            sock,
            "--state-dir",
            t / "state",
            "--lists-dir",
            t / "lists",
            "--spec",
            spec,
            "--allow-uid",
            str(os.getuid()),
        ]
        with (t / "log").open("w+") as log, sp.Popen(cmd, env=env, stdout=log, stderr=log) as p:
            try:
                for _ in range(150):
                    if sock.is_socket() or p.poll() is not None:
                        break
                    time.sleep(0.04)
                assert sock.is_socket(), (t / "log").read_text()
                r = wire(sock, "warp-caps")
                assert json.loads(r["stdout"])["api"] == 1, r
                with ThreadPoolExecutor(4) as pool:
                    for r in pool.map(lambda _: wire(sock, "warp-status cf"), range(4)):
                        j = json.loads(r["stdout"])
                        assert r["code"] == 0 and j["phase"] == "not_applied" and not j["config_rev"], j
                data = json.dumps(
                    dict(request_id="ab" * 16, config_rev="10" * 16, member="all", action="repair_reset")
                ).encode()
                r = wire(sock, f"warp-action cf {len(data)}", data)
                assert json.loads(r["stdout"])["error"]["code"] == "not_applied", r
                for cmd in ["warp-action ../cf 0", "warp-action cf 8193", "warp-caps extra", "warp-status"]:
                    r = wire(sock, cmd)
                    assert r.get("error"), r
                caps = int(
                    next(
                        x.split()[1]
                        for x in Path("/proc/self/status").read_text().splitlines()
                        if x.startswith("CapEff:")
                    ),
                    16,
                )
                if os.getuid() == 0 and caps & 0xC0 == 0xC0:
                    t.chmod(0o755)
                    sock.chmod(0o666)
                    # No dependence on access to the checkout for the unprivileged peer.
                    result = sp.check_output(
                        [
                            sys.executable,
                            "-c",
                            # ctl отказывает при приёме и закрывает сокет, не читая запрос:
                            # отправка может получить EPIPE, а отказ уже лежит в буфере.
                            "import socket,sys\n"
                            "s=socket.socket(socket.AF_UNIX);s.connect(sys.argv[1])\n"
                            "try: s.sendall(b'warp-caps\\n')\n"
                            "except (BrokenPipeError, ConnectionResetError): pass\n"
                            "print(s.recv(4096).decode())",
                            str(sock),
                        ],
                        user=65534,
                        group=65534,
                        extra_groups=(),
                    )
                    assert json.loads(result)["error"] == "denied", result
                elif os.getenv("REQUIRE_UID_ACL"):
                    raise RuntimeError("UID ACL requires CAP_SETUID and CAP_SETGID")
                else:
                    print("SKIP negative UID ACL (requires CAP_SETUID/CAP_SETGID)")
                assert not list((t / "etc").rglob("jobs-*")) and not list(t.rglob("*.reg"))
            finally:
                p.terminate()
                p.wait(timeout=8)
    print("warpbroker: real socket, unapplied spec, parallel reads, invalid wire OK")


if __name__ == "__main__":
    main()
