"""Exercise the packaged owner, exec diagnostic and ctl adapter. Only loopback UDP,
no privileged device and no provision attempt (member cache intentionally corrupt)."""

import base64
import fcntl
import json
import os
from pathlib import Path
import secrets
import select
import socket
import subprocess as sp
import sys
import tempfile
import time

pkg = Path(sys.argv[1]).resolve()
binary = pkg / "plugins/warpbox/bin/warpbox"
peerpy = Path(__file__).with_name("warp-netns-peer.py").resolve()
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    t = Path(tmp)
    reg = t / "warp"
    reg.mkdir(mode=0o700)
    # Existing invalid cache fails closed before touching the ledger or API.
    (reg / "cf-1.reg").write_text("invalid\n")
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
            "/CN=local",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.pem",
        ],
        check=True,
        capture_output=True,
    )
    pin = base64.b64encode(
        sp.check_output(["openssl", "pkey", "-in", "leaf.key", "-pubout", "-outform", "der"])
    ).decode()
    key = lambda: base64.b64encode(secrets.token_bytes(32)).decode()
    scan = reg / "cf-scan.reg"
    scan.write_text(
        f"priv={key()}\npeer_pub={key()}\nv4=172.16.0.99\nmq_priv={key()}\nmq_peer={pin}\nmq_ep4=127.66.0.10\nverified=1\n"
    )
    scan.chmod(0o600)
    member = {"name": "cf.1", "device": "never-created"}
    doc = {
        "output": {
            "kind": "warp",
            "name": "cf",
            "keys": {"transport": "masque", "optimization": False, "repair": {"mode": "off"}},
            "members": [member],
        },
        "paths": {"etc": tmp, "plugin_state": tmp, "state": tmp},
    }
    Path("conf.json").write_text(json.dumps(doc))
    rev = "ab" * 16
    env = dict(
        os.environ,
        LD_LIBRARY_PATH=f"{pkg}:{pkg}/plugins/net1/lib",
        STEER_PLUGIN_CONF=tmp + "/conf/warpbox",
        STEER_CTL_CONTEXT="1",
    )
    with tempfile.TemporaryFile() as lease:
        fcntl.lockf(lease, fcntl.LOCK_EX, 1, 0)
        client, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with client, child:
            ctx = dict(
                broker=1,
                watch=True,
                instance="ab" * 8,
                out="cf",
                config_rev=rev,
                members=[{"out": "cf.1"}],
                owner_fd=client.fileno(),
                lease_fd=lease.fileno(),
            )

            def call(cmd, *args):
                p = sp.run(
                    [binary, cmd, "cf", *args],
                    input=json.dumps(ctx),
                    text=True,
                    capture_output=True,
                    env=env,
                    pass_fds=(client.fileno(), lease.fileno()),
                    timeout=4,
                )
                j = json.loads(p.stdout)
                assert p.returncode == 0 or not j["ok"], (j, p.stderr)
                return j

            def submit(action="scan", **extra):
                rid = secrets.token_hex(16)
                Path("req").write_text(
                    json.dumps(dict(request_id=rid, member=1, action=action, config_rev=rev, **extra))
                )
                for _ in range(10):
                    ack = call("warp-action", "req")
                    if ack.get("ok"):
                        break
                    assert ack["error"]["code"] == "busy", ack
                    time.sleep(0.1)
                assert ack.get("state") == "queued", ack
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    j = call("warp-job", rid)
                    if j.get("state") not in ("running", "queued"):
                        return j
                    time.sleep(0.15)
                raise AssertionError("no terminal receipt")

            with sp.Popen([sys.executable, "-Bu", peerpy, "scan-probe"], stdout=sp.PIPE) as peer:
                try:
                    assert select.select([peer.stdout], [], [], 5)[0] and int(peer.stdout.readline()) == 8443
                    # The service may start with no stdin; tmpfile() then gets
                    # fd 0 and dup2(0, 0) alone does not clear CLOEXEC.
                    launcher = "import os,sys;os.dup2(int(sys.argv[1]),3,inheritable=True);os.close(0);os.execv(sys.argv[2],sys.argv[2:])"
                    with sp.Popen(
                        [
                            sys.executable,
                            "-c",
                            launcher,
                            str(child.fileno()),
                            binary,
                            "warp",
                            "cf",
                            "--conf",
                            "conf.json",
                        ],
                        env=dict(env, STEER_EVENT_FD="3", STEER_SUPD=f"{os.getpid()}:0:test"),
                        pass_fds=(child.fileno(),),
                    ) as owner:
                        try:
                            assert submit("restart")["results"][0]["error"]["code"] == "no_active_config"
                            before = scan.read_bytes()
                            for i in range(2):
                                j = submit()
                                assert j["state"] == "succeeded", j
                                point = j["scan"]["points"][0]
                                assert (
                                    point["verdict"] == "eligible"
                                    and len(point["candidate_id"]) == 32
                                    and point["endpoint"] == {"ip": "127.66.0.10", "port": 8443}
                                ), j
                                assert call("warp-action", "req") == j
                                if i:
                                    assert first != point["candidate_id"]
                                first = point["candidate_id"]
                            assert (
                                submit("apply_candidate", candidate_id="f" * 32, pin=True)["results"][0][
                                    "error"
                                ]["code"]
                                == "stale_candidate"
                            )
                            req = json.loads(Path("req").read_text())
                            req["pin"] = False
                            Path("req").write_text(json.dumps(req))
                            assert call("warp-action", "req")["error"]["code"] == "idempotency_conflict"
                            assert set(Path("probe-sources").read_text().split()) == {"172.16.0.99"}
                            assert scan.read_bytes() == before
                            # Misfiled credential from another retired slot: reject before sending a packet.
                            duplicate = reg / "old-group-7.reg"
                            duplicate.write_bytes(before)
                            nprobes = Path("probe-sources").read_bytes()
                            assert submit()["results"][0]["error"]["code"] == "no_scan_registration"
                            assert Path("probe-sources").read_bytes() == nprobes
                            duplicate.unlink()
                            scan.write_text("broken\n")
                            j = submit()
                            assert j["results"][0]["error"]["code"] == "no_scan_registration", j
                            assert (reg / "cf-1.reg").read_text() == "invalid\n"
                        finally:
                            owner.terminate()
                            owner.wait(timeout=5)
                finally:
                    peer.terminate()
print(
    "PASS packaged owner: separate probe, repeated scan, idempotency, actual loopback CONNECT-IP, no fallback"
)
