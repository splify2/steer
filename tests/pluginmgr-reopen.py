"""Проверка отдельными процессами: настоящие архив, rename, ссылки и state.json."""

import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tarfile
import tempfile
import time


BIN = Path(sys.argv[1]).resolve()
OLD, NEW = "1.0.0", "1.1.0"


def package(file, version, *, missing_dep=False, conf=False, hook_fail=False, payload=None, plain=False, fields=None, hook=None):
    name = "demo-old" if version == OLD else "demo-new"
    manifest = {
        "schema": 1, "id": "demo", "version": version, "arch": "all",
        "compat": {"steer-api": "^1.3"}, "permissions": ["fs:/fixture/"],
        "steer": {"links": [
            {"path": "/fixture/demo-shared", "target": name},
            {"path": f"/fixture/{name}", "target": name},
        ]},
        "keep": [f"/fixture/keep-{version}"],
    }
    if plain:
        manifest["id"] = "plain"
        del manifest["steer"], manifest["keep"]
    if missing_dep:
        manifest["requires"] = {"plugins": {"missing": "^1.0"}}
    if conf:
        manifest["steer"]["links"].append(
            {"path": "/fixture/conf", "target": name, "mode": "conf"})
    if fields:
        manifest.update(fields)
    files = {"plugin.json": json.dumps(manifest).encode(), name: (payload or version).encode()}
    if hook_fail or hook:
        manifest["scripts"] = {"postinst": "postinst"}
        files["plugin.json"] = json.dumps(manifest).encode()
        files["postinst"] = hook or b'#!/bin/sh\n[ "$1" = --check ]\n'
    entries = "".join(f"{hashlib.sha256(b).hexdigest()} {len(b)} "
                      f"{'0755' if n == 'postinst' else '0644'} {n}\n"
                      for n, b in files.items())
    with tarfile.open(file, "w:gz", format=tarfile.USTAR_FORMAT) as tar:
        for n, b in [("plugin.json", files["plugin.json"]),
                     ("MANIFEST", f"s2p 1 {manifest['id']} {version} all\n{entries}".encode()),
                     ("MANIFEST.sig", b""), *((n, b) for n, b in files.items() if n != "plugin.json")]:
            member = tarfile.TarInfo(n)
            member.size = len(b)
            member.mode = 0o755 if n == "postinst" else 0o644
            tar.addfile(member, io.BytesIO(b))


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.env = {"PATH": os.defpath, "STEER_PLUGIN_ARCH": "fixture",
                    "STEER_PLUGIN_INITD": "", "STEER_SOCKET": str(self.root / "socket")}
        for k, p in dict(DIR="plugins", ETC="etc", KEYS="keys", SEED="seed",
                         RUN="run", TMP="tmp", KEEPD="keep.d/plugins", SYSROOT="sys",
                         PKG="no-pkg-manager", SPEC="no-spec").items():
            self.env["STEER_PLUGIN_" + k] = str(self.root / p)
        self.env["STEER_SPEC"] = str(self.root / "no-spec")
        self.marker = self.root / "plugins/.install-in-progress"
        self.state = self.root / "etc/state.json"
        for v in (OLD, NEW):
            package(self.root / v, v)

    def run(self, *args, fault=""):
        return subprocess.run([BIN, "plugin", *args, "--json"], cwd=self.root,
                              env={**self.env, "PM_TEST_FAULT": fault},
                              capture_output=True, text=True, timeout=10)

    def install(self, version, fault=""):
        return self.run("install", "--unsigned", "--file", version, fault=fault)

    def generation(self):
        entry = json.loads(self.state.read_text())["plugins"].get("demo") if self.state.exists() else None
        folder = self.root / "plugins/demo"
        links = self.root / "sys/fixture"
        keep = self.root / "keep.d/plugins"
        if entry is None:
            assert not folder.exists() and not list(links.glob("demo-*"))
            assert not keep.exists() or "/fixture/keep-" not in keep.read_text()
            return None
        version = entry["version"]
        assert version in (OLD, NEW), entry
        name = "demo-old" if version == OLD else "demo-new"
        assert json.loads((folder / "plugin.json").read_text())["version"] == version
        assert (folder / name).read_text() == version
        assert {p.name for p in links.glob("demo-*")} == {"demo-shared", name}
        assert all(p.is_symlink() and p.read_text() == version for p in links.glob("demo-*"))
        assert [p for p in keep.read_text().splitlines() if p.startswith("/fixture/keep-")] == [
            f"/fixture/keep-{version}"]
        return version


def result(r):
    assert r.stdout, (r.returncode, r.stderr)
    return json.loads(r.stdout)


def assert_degraded(r):
    assert r.returncode == 1 and result(r)["code"] == "plugin.install_degraded", (
        r.returncode, r.stdout, r.stderr)


def assert_killed(r):
    assert r.returncode == -signal.SIGKILL, (r.returncode, r.stdout, r.stderr)


def crash(f, initial, fault):
    if initial:
        assert f.install(OLD).returncode == 0 and f.generation() == OLD
        # Старые/неизвестные поля и форматирование должны пережить replay.
        data = json.loads(f.state.read_text())
        data["legacy_unknown"] = {"foo": [1, 2]}
        f.state.write_text(json.dumps(data, indent=4))
    old_state = f.state.read_bytes() if initial else None
    r = f.install(NEW, fault)
    assert_killed(r)
    reopened = f.run("status")
    assert reopened.returncode == 0 and result(reopened)["ok"], (reopened.stdout, reopened.stderr)
    assert not f.marker.exists()
    if fault == "after:commit":
        assert f.generation() == NEW
    else:
        assert f.generation() == initial
        assert (f.state.read_bytes() if f.state.exists() else None) == old_state


def io_error(f, step):
    assert f.install(OLD).returncode == 0 and f.generation() == OLD
    data = json.loads(f.state.read_text())
    data["legacy_unknown"] = "kept"
    f.state.write_text(json.dumps(data, indent=4))
    old_state = f.state.read_bytes()
    r = f.install(NEW, f"eio:{step}")
    assert r.returncode and not result(r)["ok"], (r.returncode, r.stdout)
    assert f.run("status").returncode == 0 and f.generation() == OLD
    assert not f.marker.exists()
    if step in {"marker", "prev", "place", "state", "keep"}:
        assert f.state.read_bytes() == old_state
    if step == "state":
        assert result(r)["code"] == "plugin.write_failed"
        assert NEW not in json.loads(f.state.read_text())["plugins"]["demo"]["bad_versions"]


def replay_error(f):
    assert f.install(OLD).returncode == 0
    assert_degraded(f.install(NEW, "eio-always:state"))
    assert f.marker.exists()
    assert_degraded(f.run("status", fault="eio:state"))
    assert f.marker.exists()
    assert f.run("status").returncode == 0 and f.generation() == OLD
    assert not f.marker.exists()


def replay_twice(f, step):
    assert f.install(OLD).returncode == 0
    assert_killed(f.install(NEW, "after:state"))
    assert_killed(f.run("status", fault=step))
    assert f.marker.exists()
    reopened = f.run("migrate")
    assert reopened.returncode == 1 and result(reopened)["code"] == "plugin.seed_no_index"
    assert f.run("status").returncode == 0 and f.generation() == OLD
    assert not f.marker.exists()


def unsafe(f):
    assert f.install(OLD).returncode == 0
    package(f.root / NEW, NEW, conf=True)
    assert_killed(f.install(NEW, "after:keep"))
    assert_degraded(f.run("status"))
    assert_degraded(f.run("migrate"))
    assert f.marker.exists()
    assert (f.root / "sys/fixture/conf").read_text() == NEW


def foreign(f):
    assert f.install(OLD).returncode == 0
    assert_killed(f.install(NEW, "after:state"))
    path = f.root / "sys/fixture/demo-shared"
    path.unlink()
    path.write_text("foreign")
    assert_degraded(f.run("status"))
    assert_degraded(f.run("migrate"))
    assert f.marker.exists() and path.read_text() == "foreign"


def malformed_marker(f):
    assert f.install(OLD).returncode == 0
    assert_killed(f.install(NEW, "after:state"))
    f.marker.write_text("unknown format\n")
    assert_degraded(f.run("list"))
    assert_degraded(f.run("migrate"))
    assert f.marker.read_text() == "unknown format\n"


def unreadable_state(f):
    assert f.install(OLD).returncode == 0
    f.state.unlink()
    f.state.mkdir()
    r = f.run("status")
    assert r.returncode == 1 and result(r)["code"] == "plugin.file_unreadable"


def same_version(f):
    assert f.install(OLD).returncode == 0
    assert f.run("disable", "demo").returncode == 0
    baseline = f.state.read_bytes()
    package(f.root / "same", OLD, payload="new build")
    assert_killed(f.install("same", "after:state"))
    assert (f.root / "plugins/demo/demo-old").read_text() == "new build"
    assert f.run("status").returncode == 0 and f.generation() == OLD
    assert f.state.read_bytes() == baseline
    assert json.loads(baseline)["plugins"]["demo"]["state"] == "disabled"


def legacy_conf(f):
    for v in (OLD, NEW):
        package(f.root / v, v, conf=True)
    assert f.install(OLD).returncode == 0
    path = f.root / "sys/fixture/conf"
    path.write_text("mine")
    assert f.install(NEW).returncode == 0 and f.generation() == NEW
    assert path.read_text() == "mine"


def legacy_hook(f):
    assert f.install(OLD).returncode == 0
    package(f.root / NEW, NEW, hook_fail=True)
    r = f.install(NEW)
    assert r.returncode == 1 and result(r)["code"] == "plugin.health_failed_restored"
    assert f.run("status").returncode == 0 and f.generation() == OLD
    assert NEW in json.loads(f.state.read_text())["plugins"]["demo"]["bad_versions"]


def missing_dep(f):
    assert f.install(OLD).returncode == 0
    package(f.root / NEW, NEW, missing_dep=True)
    r = f.install(NEW)
    assert r.returncode and result(r)["code"] == "plugin.needs_plugin"
    assert f.run("status").returncode == 0 and f.generation() == OLD


def duplicate_group(f):
    assert f.install(OLD).returncode == 0
    package(f.root / "bad", "1.2.0", hook_fail=True)
    r = f.run("install", "--unsigned", "--file", NEW, "--file", "bad")
    assert f.generation() == OLD
    assert r.returncode == 1 and result(r)["code"] == "plugin.duplicate_in_group", r.stdout


def group_keep(f):
    assert f.install(OLD).returncode == 0
    package(f.root / "plain", NEW, plain=True)
    r = f.run("install", "--unsigned", "--file", NEW, "--file", "plain", fault="eio:keep")
    assert r.returncode == 1 and result(r)["code"] == "plugin.write_failed", r.stdout
    assert f.generation() == OLD and not (f.root / "plugins/plain").exists()
    assert not json.loads(f.state.read_text())["plugins"]["demo"]["bad_versions"]


def group_no_dir(f):
    assert f.install(OLD).returncode == 0
    (f.root / "plugins/demo").rename(f.root / "saved")
    r = f.run("install", "--unsigned", "--file", NEW, "--file", "missing")
    assert r.returncode == 1
    assert json.loads(f.state.read_text())["plugins"]["demo"]["version"] == OLD
    assert not (f.root / "plugins/demo").exists()


def group_restore(f):
    assert f.install(OLD).returncode == 0
    r = f.run("install", "--unsigned", "--file", NEW, "--file", "missing", fault="eio:restore")
    assert r.returncode == 1 and result(r)["code"] == "plugin.group_rollback_failed", r.stdout
    assert (f.root / "plugins/.prev/demo/demo-old").read_text() == OLD
    assert json.loads(f.state.read_text())["plugins"]["demo"]["state"] == "failed"


def unsigned_rollback(f):
    assert f.install(OLD).returncode == 0
    data = json.loads(f.state.read_text())
    data["plugins"]["demo"].update(unsigned=False, auto_update=True, repo="signed")
    f.state.write_text(json.dumps(data))
    package(f.root / NEW, NEW, hook_fail=True)
    assert f.install(NEW).returncode == 1 and f.generation() == OLD
    assert json.loads(f.state.read_text())["plugins"]["demo"]["auto_update"]


def clock_reset(f, future=True):
    assert f.install(OLD).returncode == 0
    data = json.loads(f.state.read_text())
    data["auto"] = {"last_check": "2099-01-01T00:00:00Z", "retry_s": 2**63 - 1}
    data["plugins"]["demo"]["state"] = "pending"
    if not future:
        del data["auto"]["last_check"]
    f.state.write_text(json.dumps(data))
    r = f.run("update", "--auto", "--if-stale")
    assert r.returncode == 0 and "next" in result(r), r.stdout
    assert json.loads(f.state.read_text())["auto"]["retry_s"] == 3600


def auto_save(f):
    r = f.run("update", "--auto", fault="eio:state")
    assert r.returncode == 1 and result(r)["code"] == "plugin.write_failed", r.stdout


def busy_timer(f):
    # Только сокет, без --apply, сторожа и помощников. Менеджер уже занят,
    # поэтому auto.next остаётся в прошлом после неудачи.
    state_dir = f.root / "state"
    state_dir.mkdir()
    f.state.parent.mkdir()
    f.state.write_text('{"plugins": {}, "auto": {"next": "2000-01-01T00:00:00Z"}}')
    spec = f.root / "spec.yaml"
    spec.write_text("version: 2\noutputs:\n  d: {kind: direct}\n")
    lock = f.root / "plugins/.lock"
    lock.parent.mkdir()
    env = dict(f.env, STEER_PLUGIN_AUTO="1", STEER_PLUGINS_ROOT=str(lock.parent),
               STEER_PLUGINS_ETC=str(f.state.parent))
    log = f.root / "log"
    with lock.open("w") as fd, log.open("w") as err:
        fcntl.flock(fd, fcntl.LOCK_EX)
        proc = subprocess.Popen([BIN, "daemon", "--socket", env["STEER_SOCKET"],
                                 "--spec", spec, "--state-dir", state_dir],
                                cwd=f.root, stderr=err, env=env)
        try:
            until = time.monotonic() + 6
            while "background plugin update" not in log.read_text() and time.monotonic() < until:
                assert proc.poll() is None, log.read_text()
                time.sleep(0.05)
            time.sleep(1.4)
            assert log.read_text().count("background plugin update") == 1, log.read_text()
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def malformed_state(f, data):
    f.state.parent.mkdir()
    raw = json.dumps(data)
    f.state.write_text(raw)
    r = f.run("update", "--auto")
    assert r.returncode == 1 and result(r)["code"] == "plugin.file_unreadable", (r.returncode, r.stdout)
    assert f.state.read_text() == raw


def malformed_manifest(f, fields):
    package(f.root / OLD, OLD, fields=fields)
    r = f.install(OLD)
    assert r.returncode == 1 and not result(r)["ok"], (r.returncode, r.stdout)
    assert f.generation() is None


def malformed_seed(f):
    seed = f.root / "seed"
    seed.mkdir()
    (seed / "index.json").write_text('{"plugins":[{}]}')
    r = f.run("migrate")
    assert r.returncode == 1 and result(r)["code"] == "plugin.seed_no_index", (r.returncode, r.stdout)


def malformed_theme(f):
    package(f.root / OLD, OLD, fields={"themes": [{"id": "test", "file": "theme.json"}]})
    assert f.install(OLD).returncode == 0
    (f.root / "plugins/demo/theme.json").write_text("[{}]")
    r = f.run("status", "demo")
    assert r.returncode == 0 and result(r)["ok"], (r.returncode, r.stdout)


def unpack_error(f):
    r = f.install("missing")
    assert r.returncode == 1 and result(r)["args"].get("id") == "missing", r.stdout


def long_ensure(f):
    r = f.run("ensure", *(["demo"] * 15), "bad/name")
    assert r.returncode == 1 and result(r)["code"] == "plugin.bad_name", r.stdout


def hook_eof(f):
    assert f.install(OLD).returncode == 0
    package(f.root / NEW, NEW, hook=b"""#!/bin/sh
[ "$1" = --check ] && exit 0
exec >/dev/null 2>&1
: >"$STEER_PLUGIN_DIR/../../tick"
sleep 1
""")
    r = f.install(NEW, "clock")
    assert r.returncode == 1 and result(r)["code"] == "plugin.health_failed_restored", r.stdout
    assert "код 124" in result(r)["error"] and f.generation() == OLD


def legacy(f):
    assert f.install(OLD).returncode == 0
    assert f.install(NEW).returncode == 0 and f.generation() == NEW
    assert f.run("status").returncode == 0


if __name__ == "__main__":
    checks = [(fn.__name__, fn) for fn in (legacy, missing_dep, replay_error, unsafe, foreign,
                                         malformed_marker, unreadable_state, same_version,
                                         legacy_conf, legacy_hook, duplicate_group, group_keep,
                                         group_no_dir, group_restore, unsigned_rollback,
                                         clock_reset, auto_save, busy_timer, malformed_seed,
                                         malformed_theme, unpack_error, long_ensure, hook_eof)]
    for data in ([{}], {"plugins": [{}]}, {"plugins": "lost"}, {"plugins": {"demo": []}},
                 {"plugins": {"demo": {"bad_versions": ["1.0"]}}}, {"schema": 2, "plugins": {}}):
        checks.append((f"state {data}", lambda f, d=data: malformed_state(f, d)))
    for fields in ({"compat": ["1.0"]}, {"requires": {"plugins": ["missing"]}}):
        checks.append((f"manifest {fields}", lambda f, d=fields: malformed_manifest(f, d)))
    checks += [("retry_s", lambda f: clock_reset(f, False))]
    checks += [(f"EIO {s}", lambda f, s=s: io_error(f, s))
               for s in ("marker", "prev", "place", "link", "state", "keep")]
    checks += [(f"replay {s}", lambda f, s=s: replay_twice(f, s))
               for s in ("after:unplace", "after:restore", "before:link-old", "after:state")]
    for v in (OLD, None):
        for fault in ("before:marker", "after:marker", "before:prev", "after:prev", "before:place",
                      "after:place", "before:link", "after:link", "before:state", "after:state",
                      "after:keep", "before:commit", "after:commit"):
            if v or not fault.endswith(":prev"):
                checks.append((f"{v} {fault}", lambda f, v=v, fault=fault: crash(f, v, fault)))
    failed = 0
    for name, fn in checks:
        with tempfile.TemporaryDirectory(prefix="pm-reopen-") as d:
            try:
                fn(Fixture(d))
                print(f"PASS {name}")
            except (AssertionError, OSError, KeyError) as e:
                print(f"FAIL {name}: {type(e).__name__} {e}")
                failed += 1
    sys.exit(bool(failed))
