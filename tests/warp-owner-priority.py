"""Real owner IPC and warp-action receipts; the helper uses offline fixtures."""

import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


helper, control = map(os.path.abspath, sys.argv[1:])
rev = "a" * 32
rotate_id = "1" * 32


def wait_for(check):
    end = time.monotonic() + 8
    while time.monotonic() < end:
        value = check()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("owner fixture did not reach expected state")


def exercise(stage):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as lease:
        root = Path(tmp)
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        fcntl.lockf(lease, fcntl.LOCK_EX, 1)
        env = dict(os.environ, STEER_CTL_CONTEXT="1", STEER_OWNER_RUN="priority-test",
                   STEER_PLUGIN_CONF=str(root / "conf" / "warpbox"))
        context = dict(
            broker=1, instance="a" * 16, out="cf", config_rev=rev, watch=True,
            members=[{"out": f"cf.{i}", "device": "slotdev"} for i in range(1, 4)],
            owner_fd=left.fileno(), lease_fd=lease.fileno(),
        )
        with (root / "helper.log").open("w+") as log:
            owner = subprocess.Popen(
                [helper, "--owner-priority", str(right.fileno()), stage],
                cwd=root, env=env, pass_fds=(right.fileno(),), stderr=log,
            )
            right.close()

            def ctl(*args, expected=0, ctx=context):
                p = subprocess.run(
                    [control, *args], input=json.dumps(ctx), env=env, text=True,
                    pass_fds=(left.fileno(), lease.fileno()) if left.fileno() >= 0 else (),
                    capture_output=True, timeout=15,
                )
                assert p.returncode == expected, (args, p.returncode, p.stdout, p.stderr)
                return json.loads(p.stdout)

            def action(name, rid, expected=0):
                body = root / "request.json"
                body.write_text(json.dumps(dict(action=name, request_id=rid, config_rev=rev, member=1)))
                return ctl("warp-action", "cf", str(body), expected=expected)

            try:
                if stage == "reset":
                    assert action("repair_reset", rotate_id)["state"] == "queued"
                    job = ctl("warp-job", "cf", rotate_id)
                    assert job["results"][0]["state"] == "changed", job
                    left.close()
                    assert owner.wait(timeout=5) == 0, (root / "helper.log").read_text()
                    return
                scan_pid = None
                if stage == "scan":
                    marker = root / "scan-pid"
                    scan_pid = int(wait_for(lambda: marker.exists() and marker.read_text().strip()))
                else:
                    wait_for(lambda: (root / "switch-started").exists())
                    assert (root / "cf-1.intent").exists()
                assert action("rotate", rotate_id)["state"] == "queued"
                if scan_pid is not None:
                    try:
                        os.kill(scan_pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        raise AssertionError("background scan was not reaped before manual admission")
                wait_for(lambda: (root / "rotate-started").exists())
                assert action("restart", "2" * 32, expected=1)["error"]["code"] == "busy"
                assert action("repair_reset", "3" * 32, expected=1)["error"]["code"] == "busy"
                (root / "rotate-finish").touch()

                def result():
                    job = ctl("warp-job", "cf", rotate_id)
                    return job if job["state"] not in ("queued", "running") else None

                job = wait_for(result)
                assert job["state"] == "succeeded" and job["results"][0]["state"] == "changed", job
                left.close()
                assert owner.wait(timeout=5) == 0, (root / "helper.log").read_text()
                state = json.loads((root / "owner-state.json").read_text())
                status = ctl("warp-status", "cf", ctx=dict(context, pid=state["pid"], run=state["run"], state=state))
                assert [(e["member"], e["code"]) for e in status["repair"]["events"]].count(
                    (1, "cancelled_by_owner")
                ) == 1, status
                log.seek(0)
                assert "cf.1: ручное действие rotate — отменяю автоподбор" in log.read()
            finally:
                left.close()
                if owner.poll() is None:
                    owner.kill()
                    owner.wait()


exercise("reset")
exercise("scan")
exercise("switch")

print("PASS WARP owner priority: scan reaped, interrupted switch replayed, rotate succeeded, manual busy, cooldown and cancellation event")
