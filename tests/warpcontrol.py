"""Offline wire/storage tests. The C owner consumes a real SCM_RIGHTS capability.
No external endpoints, root privileges or simulated Cloudflare credentials."""

import concurrent.futures
import fcntl
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

binary = os.path.abspath(sys.argv[1])
rev = "ab" * 16
rid = "01" * 16
ctx = dict(
    broker=1,
    instance="ab" * 8,
    out="cf",
    config_rev=rev,
    pid=42,
    run="test",
    keys={},
    pick="order",
    order=["cf.2", "cf.1"],
    selected="cf.2",
    in_use=False,
    members=[{"out": f"cf.{i}", "device": f"w{i}", "eligible": 1} for i in [1, 2]],
)
ctx["state"] = dict(
    pid=42,
    members=[dict(out="cf.2", ok=True, ip="192.0.2.1", port=500, seen="DE", colo="FRA", token="SECRET")],
)
req = dict(request_id=rid, config_rev=rev, action="repair_reset", member="all")


def call(cmd, *args, context=ctx, code=0, body=None, fds=(), error=None, env=None):
    if body is not None:
        args += (str(root / "body"),)
        Path(args[-1]).write_bytes(body.encode() if isinstance(body, str) else json.dumps(body).encode())
    p = sp.run(
        [binary, cmd, *args],
        input=json.dumps(context),
        text=True,
        capture_output=True,
        env=dict(os.environ, **(env or {})),
        pass_fds=fds,
        timeout=4,
    )
    assert p.returncode == code, (cmd, p.stdout, p.stderr, code)
    assert "SECRET" not in p.stdout and len(p.stdout.splitlines()) == 1
    j = json.loads(p.stdout)
    assert j["schema"] == 1 and j["ok"] == (not error), j
    if error:
        assert j["error"]["code"] == error, j
    return j


points = [dict(verdict="eligible", colo="DME", fallback="ru_colo_fallback", token="SECRET"),
          dict(verdict="eligible", colo="HEL")]
job = dict(state="succeeded", scan=dict(points=points))
cli = json.loads(sp.check_output([binary, "scan-cli"], env=dict(os.environ, TEST_JOB=json.dumps(job)), timeout=3))
assert cli["points"][0].get("fallback") == "ru_colo_fallback", cli
assert "fallback" not in cli["points"][1] and "SECRET" not in str(cli)


def check_busy_state():
    def member(state):
        return state["members"][0]

    snapshots = sp.check_output(
        [sys.argv[2]], env=dict(os.environ, STEER_OWNER_RUN="test"), text=True, timeout=5
    ).splitlines()
    cold, before, busy, after, country, reserve, rejected, reregistered = map(json.loads, snapshots)

    assert member(cold)["health"] == "connecting" and "ip" not in member(cold)
    assert member(before)["health"] == "healthy" and member(before)["ip"] == "192.0.2.1"
    assert member(before)["colo"] == "HEL" and member(before)["seen"] == "FI"
    assert member(busy) == dict(member(before), fix=member(busy)["fix"])
    assert member(before)["fix"]["state"] == "idle" and member(busy)["fix"]["state"] == "running"
    single = dict(ctx, pid=busy["pid"], run=busy["run"], members=ctx["members"][:1], selected="cf.1", order=["cf.1"])
    for snapshot in (before, busy):
        status = call("warp-status", "cf", context=dict(single, state=snapshot))
        assert status["selected"] == 1 and status["phase"] == "ready", status
        assert member(status)["endpoint"] == {"ip": "192.0.2.1", "port": 500} and member(status)["geo"]["colo"] == "HEL"
        assert (member(status)["mask"], member(status)["junk_profile"]) == ("DNS", "wide")
        assert "i1" not in member(status)
        assert member(status)["registration"] == {"via": "finka", "api": "api.cloudflareclient.com", "verified": True}
        assert "secret-fixture" not in json.dumps(status)
    status = call("warp-status", "cf", context=dict(single, state=after))
    assert member(status)["endpoint"]["ip"] == "192.0.2.2" and member(status)["health"] == "down"
    assert status["selected"] is None and status["phase"] == "failed"
    reason = "registration_failed: api.cloudflareclient.com: 403; edge-client-api.vercel.app: 503"
    assert member(status)["reason"] == reason
    strict = dict(single, keys=dict(geo_policy="enforce", exclude_countries="ru"), state=after)
    assert member(call("warp-status", "cf", context=strict))["reason"] == reason
    status = call("warp-status", "cf", context=dict(strict, state=country))
    assert member(status)["reason"] == "no_candidate_country" and member(status)["endpoint"] is None
    assert status["selected"] is None
    status = call("warp-status", "cf", context=dict(single, state=reserve))
    assert member(status)["reason"] == "ru_colo_fallback" and member(status)["health"] == "healthy"
    assert status["selected"] == 1 and "блокировки через них не снимаются" in member(status)["reason_message"]
    print("PASS WARP status: typed country refusal, withdrawn endpoint, healthy Russian fallback warning")
    status = call("warp-status", "cf", context=dict(strict, state=rejected))
    fix = status["repair"]["members"][0]
    assert fix["state"] == "waiting" and fix["reason"] == "key_rejected", fix
    assert 86390 <= fix["next_attempt_at"] - time.time() <= 86401, fix
    assert member(status)["registration"] == {"via": None, "api": "edge-client-api.vercel.app", "verified": False}
    assert member(status)["reason"] == "key_rejected"
    assert "рукопожатия" in member(status)["reason_message"] and "warp-scan" in member(status)["reason_message"]
    assert status["repair"]["members"][0]["last_result"] == "key_rejected"
    status = call("warp-status", "cf", context=dict(single, state=reregistered))
    assert member(status)["reason"] is None and status["repair"]["members"][0]["last_result"] == "reregistered"
    for other in (dict(single, keys=dict(transport="masque"), state=after), dict(single, state=cold)):
        live = member(call("warp-status", "cf", context=other))
        assert live["registration"] == {"via": None, "api": None, "verified": False}
        assert live["mask"] is None and live["junk_profile"] is None
    print("PASS WARP status: per-slot mask and J profile, busy snapshot, null for MASQUE and unknown")


def action(request, ok=True, authorized=True, interrupt=False):
    with tempfile.TemporaryFile() as lease:
        left, right = socket.socketpair()
        with left, right:
            if authorized:
                fcntl.lockf(lease, fcntl.LOCK_EX, 1, 0)
            with sp.Popen(
                [binary, "owner", str(right.fileno())],
                pass_fds=(right.fileno(),),
                env=dict(os.environ, **({"TEST_INTERRUPT": "1"} if interrupt else {})),
            ) as owner:
                args = (left.fileno(), lease.fileno())
                j = call(
                    "warp-action",
                    "cf",
                    context=dict(ctx, owner_fd=args[0], lease_fd=args[1]),
                    body=request,
                    fds=args,
                )
                assert j["state"] == "queued"
                assert owner.wait(timeout=2) == (0 if ok else 1)
    return call("warp-job", "cf", request["request_id"])


def check_abandoned():
    directory = conf / ("jobs-" + ctx["instance"])
    directory.mkdir(mode=0o700, parents=True)
    conf.chmod(0o700)
    job_id = "fe" * 16
    name = "cf@" + job_id
    now = int(time.time())
    receipt = directory / name
    receipt.write_text(f"2 {rev} {now} 0 1 2 0 -- 0 -\n")
    receipt.chmod(0o600)
    phase = directory / (":phase-" + name)
    phase.write_text(f"1 scan {now}\n")
    phase.chmod(0o600)
    with (directory / ".work-cf").open("w+") as marker, tempfile.TemporaryFile() as lease:
        marker.write(name)
        marker.flush()
        os.fchmod(marker.fileno(), 0o600)
        fcntl.flock(marker, fcntl.LOCK_EX)
        assert call("warp-job", "cf", job_id)["state"] == "running"
        fcntl.flock(marker, fcntl.LOCK_UN)
        job = call("warp-job", "cf", job_id)
        assert job["results"][0]["error"]["code"] == "interrupted" and receipt.read_text().split()[6] == "2"
        # A duplicate that still holds a lock on the old marker can't revive a terminal receipt.
        fcntl.flock(marker, fcntl.LOCK_EX)
        fcntl.lockf(lease, fcntl.LOCK_EX, 1, 0)
        assert call("warp-status", "cf")["active_job"] is None
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        scan_id = "fc" * 16
        with left, right, sp.Popen([binary, "scan-owner", str(right.fileno())],
                                   pass_fds=(right.fileno(),)) as owner:
            ack = call("warp-action", "cf", body=dict(req, request_id=scan_id, member=1, action="scan"),
                       context=dict(ctx, owner_fd=left.fileno(), lease_fd=lease.fileno()),
                       fds=(left.fileno(), lease.fileno()))
            assert ack["job_id"] == scan_id and owner.wait(timeout=2) == 0
    assert call("warp-job", "cf", scan_id)["results"][0]["error"]["code"] == "interrupted"
    print("PASS WARP receipt: abandoned scan becomes interrupted; stale marker does not block the next dispatch")


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    conf = root / "conf" / "warpbox"
    os.environ.update(STEER_PLUGIN_CONF=str(conf), STEER_CTL_CONTEXT="1")
    if "--status-only" in sys.argv:
        check_busy_state()
        sys.exit(0)
    check_abandoned()
if "--abandoned-only" in sys.argv:
    sys.exit(0)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    conf = root / "conf" / "warpbox"
    os.environ.update(STEER_PLUGIN_CONF=str(conf), STEER_CTL_CONTEXT="1")
    caps = call("warp-caps")
    assert caps["registration_policy"]["builtin_bootstrap"] is True
    with tempfile.TemporaryDirectory() as etc:
        settings = Path(etc) / "plugins/conf/warpbox/settings.json"
        settings.parent.mkdir(parents=True)
        settings.write_text('{"registration_policy":{"builtin_bootstrap":false}}')
        disabled = call("warp-caps", context=dict(ctx, router_etc=etc), env={"STEER_PLUGINS_ETC": ""})
        assert disabled["registration_policy"]["builtin_bootstrap"] is False
    assert caps["actions"] == [
        "repair_reset",
        "scan",
        "apply_candidate",
        "unpin",
        "repick",
        "restart",
        "rotate",
    ]
    assert "scheduled" in caps["repair_modes"] and caps["limits"]["candidate_ttl_s"] == 600
    assert (
        call("warp-status", "cf", context=dict(ctx, watch=True))["members"][1]["capabilities"]
        == caps["actions"]
    )
    s = call("warp-status", "cf")
    assert s["selected"] == 2 and s["order"] == [2, 1] and not s["in_use"]
    assert s["members"][1]["geo"]["seen_country"] == "DE" and s["members"][0]["metrics"]["rx_bytes"] is None
    check_busy_state()
    big = dict(
        ctx, members=[{"out": f"cf.{i}"} for i in range(1, 256)], order=[f"cf.{i}" for i in range(255, 0, -1)]
    )
    big["state_json"] = json.dumps(
        {"pid": 42, "run": "test", "members": [{"out": m["out"], "ok": True} for m in big["members"]]}
    )
    large = call("warp-status", "cf", context=big)
    assert len(large["members"]) == 255 and large["order"] == list(range(255, 0, -1))
    assert not conf.exists()
    stale = dict(ctx, state=dict(ctx["state"], run="previous"))
    assert call("warp-status", "cf", context=stale)["selected"] is None
    assert (
        call("warp-status", "cf", context={"broker": 1, "error": "not_applied", "out": "cf"})["phase"]
        == "not_applied"
    )
    new = json.loads(json.dumps(ctx))
    new["keys"] = {"transport": "masque", "geo_policy": "enforce", "exclude_countries": "ru"}
    row = new["state"]["members"][0]
    row.update(
        geo=dict(verdict="allowed", warp=True, ip="2001:db8::8", observed_at=int(time.time())),
        generation=3,
        metrics=dict(rx_bytes="18446744073709551615", tx_bytes="0"),
    )
    s = call("warp-status", "cf", context=new)
    assert s["members"][1]["geo"]["ip"] == "2001:db8::8" and s["members"][1]["endpoint"]["ip"] == "192.0.2.1"
    assert s["members"][1]["metrics"]["rx_bytes"] == "18446744073709551615" and s["selected"] == 2
    assert call("warp-status", "cf", context=dict(new, state_json=json.dumps(new["state"])))["selected"] == 2
    assert call("warp-status", "cf", context=dict(new, state_json='{},"pid":42'))["selected"] is None
    row["geo"]["observed_at"] -= 180
    assert call("warp-status", "cf", context=new)["selected"] is None
    row["geo"]["observed_at"] += 180
    new["members"][1]["eligible"] = 0
    assert call("warp-status", "cf", context=new)["members"][1]["reason"] == "geo_unknown"
    for body in [
        dict(req, extra=1),
        dict(req, member=True),
        dict(req, member=1.5),
        dict(req, member=0),
        dict(req, member=3),
        dict(req, request_id="../x"),
        json.dumps(req)[:-1] + ',"member":1}',
        json.dumps(req).replace('"all"', "01"),
        json.dumps(req).replace("repair_reset", "repair_reset\\u0000x"),
        "x" * 8193,
        dict(req, member=10**100),
        dict(req, action="apply_candidate", member=1, pin=False),
        dict(req, action="apply_candidate", member=1, candidate_id="ab" * 16, pin=1),
        dict(req, action="repick", strategy="fastest"),
        dict(req, action="restart", allow_unpin=True),
        dict(req, action="rotate", allow_unpin="true"),
    ]:
        call("warp-action", "cf", body=body, code=2, error="invalid_argument")
    for body, error in [
        (dict(req, config_rev="ff" * 16), "stale_revision"),
        (dict(req, action="rotate"), "not_supported"),
        (req, "helper_unavailable"),
    ]:
        call("warp-action", "cf", body=body, code=1, error=error)
    assert not conf.exists()
    outside = root / "elsewhere"
    outside.mkdir()
    conf.parent.symlink_to(outside, target_is_directory=True)
    call("warp-action", "cf", context=dict(ctx, owner_fd=99, lease_fd=98), body=req, code=1, error="io_error")
    assert not list(outside.iterdir())
    conf.parent.unlink()
    job = action(req)
    assert [r["state"] for r in job["results"]] == ["unchanged", "changed"]
    directory = conf / ("jobs-" + ctx["instance"])
    receipt = directory / ("cf@" + rid)
    assert directory.stat().st_mode & 0o777 == 0o700 and receipt.stat().st_mode & 0o777 == 0o600
    removed = dict(ctx, error="not_found")
    assert call("warp-action", "cf", context=removed, body=req) == job
    call("warp-action", "cf", body=dict(req, member=1), code=1, error="idempotency_conflict")
    call("warp-job", "cf", "xx", code=2, error="invalid_argument")
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        assert all(
            j == job for j in pool.map(lambda _: call("warp-job", "cf", rid, context=removed), range(8))
        )
    bad = action(dict(req, request_id="02" * 16), False, False)
    assert bad["results"][0]["error"]["code"] == "interrupted"
    bad = action(dict(req, request_id="03" * 16), False, True, True)
    assert bad["state"] == "failed"
    # Durable intent without a live writer: recovery never sends it again.
    data = receipt.read_text().split()
    data[3] = "0"
    data[6] = "0"
    receipt.write_text(" ".join(data) + "\n")
    with (directory / ".active").open("r+") as marker:
        fcntl.flock(marker, fcntl.LOCK_EX)
        marker.seek(0)
        marker.truncate()
        marker.write("cf-backup@" + rid)
        marker.flush()
        assert call("warp-status", "cf")["active_job"] is None
        assert call("warp-status", "cf-backup", context=dict(ctx, out="cf-backup"))["active_job"] == rid
    assert call("warp-job", "cf", rid)["state"] == "failed"
    assert call("warp-status", "cf")["repair"]["events"][0]["code"] == "interrupted"
    # A worker death after member 1 committed must not erase or repeat it.
    interrupted = "fe" * 16
    name = "cf@" + interrupted
    now = int(time.time())
    done = {"member": 1, "state": "changed", "old_preserved": False, "error": None}
    for prefix, text in [
        ("", f"7 {rev} {now} 0 0 2 0 -- 0 -\n"),
        (":phase-", f"2 verify {now}\n"),
        (":rows-", json.dumps([done])),
    ]:
        path = directory / (prefix + name)
        path.write_text(text)
        path.chmod(0o600)
    with (directory / ".work-cf").open("w") as marker:
        marker.write(name)
        marker.flush()
        os.fchmod(marker.fileno(), 0o600)
        fcntl.flock(marker, fcntl.LOCK_EX)
        live = call("warp-job", "cf", interrupted)
        assert live["state"] == "running" and live["phase"] == "verify" and live["results"][0] == done, live
    partial = call("warp-job", "cf", interrupted)
    assert partial["state"] == "partial" and partial["results"][0] == done
    assert partial["results"][1]["error"]["code"] == "interrupted"
    assert (directory / name).read_text().split()[6] == "2"
    for prefix in ["", ":phase-", ":rows-"]:
        (directory / (prefix + name)).unlink()
    for i in range(24):
        action(dict(req, request_id=f"{i+10:032x}"))
    assert len(call("warp-status", "cf")["repair"]["events"]) == 5
    assert len((directory / ".history-cf").read_text().splitlines()) == 20
    body = dict(req, request_id="ff" * 16)
    evil = directory / ("cf@" + body["request_id"])
    evil.symlink_to(receipt)
    call("warp-job", "cf", body["request_id"], code=1, error="io_error")
    evil.unlink()
    call("warp-job", "cf", rid, context=dict(ctx, instance="00" * 8), code=1, error="job_expired")
    # Fill remaining slots using the exact on-disk fixture; no eviction of unexpired IDs.
    for i in range(128 - len(list(directory.glob("cf@*")))):
        (directory / f"cf@{i+1000:032x}").write_bytes(receipt.read_bytes())
        (directory / f"cf@{i+1000:032x}").chmod(0o600)
    call(
        "warp-action",
        "cf",
        context=dict(ctx, owner_fd=99, lease_fd=98),
        body=body,
        code=1,
        error="rate_limited",
    )
    data = receipt.read_text().split()
    data[2] = "1"
    receipt.write_text(" ".join(data) + "\n")
    call("warp-job", "cf", rid, code=1, error="job_expired")
    # После гибели владельца могли остаться незавершённые записи отчёта.
    sides = [directory / (prefix + receipt.name + suffix)
             for prefix in (":phase-", ":rows-", ":result-") for suffix in ("", ".tmp")]
    for path in sides:
        path.touch(mode=0o600)
    action(body)
    assert not receipt.exists() and not any(path.exists() for path in sides), list(filter(Path.exists, sides))
print("warpcontrol: offline acceptance, revocation, recovery, idempotency, privacy and budgets OK")
