"""Обновление после отката migrate. Ключи и локальный HTTP-сервер даёт pluginmgrmatch.sh."""

from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socketserver
import subprocess
import sys
import threading
import time


binary, s2p, port = sys.argv[1:]
repo = Path("repo/core")
plugins = ("awg", "warpbox", "obfs", "proxy", "hysteria2", "xsteer", "vless")
old = {"net1": "1.9.9", **dict.fromkeys(plugins, "2.4.9")}
new = {"net1": "1.9.10", **dict.fromkeys(plugins, "2.4.10")}


def sdk(*args):
    subprocess.run([s2p, *args], check=True, stdout=subprocess.DEVNULL)


def publish(versions, requirement=None):
    for name, version in versions.items():
        src = Path("core-src", name)
        src.mkdir(parents=True, exist_ok=True)
        manifest = dict(schema=1, id=name, name=name, version=version,
                        arch="all", compat={"steer-api": "^1.0"})
        if name == "net1":
            manifest.update(type="library", libs=[dict(soname="libs2p-net.so.1",
                            file="lib/libs2p-net.so.1", abi="1.0")])
            (src / "lib").mkdir(exist_ok=True)
            (src / "lib/libs2p-net.so.1").write_text(version)
        else:
            manifest["requires"] = {"plugins": {"net1": requirement or "^" + versions["net1"]}}
        if name == "vless":
            (src / "bin").mkdir(exist_ok=True)
            helper = src / "bin/vless"
            helper.write_text("#!/bin/sh\nexit 0\n")
            helper.chmod(0o755)
            manifest["steer"] = {"kinds": [{"name": "tunnel:vless", "helper": {"prog": "bin/vless"}}]}
            manifest["health"] = {"timeout_s": 1}
        (src / "plugin.json").write_text(json.dumps(manifest))
        sdk("build", src, "--key", "proto.sec", "-o", "core-dist")
    Path("core-meta").write_text(json.dumps({"plugins": {
        name: {"key_role": "protocols"} for name in old}}))
    sdk("index", "core-dist", "-o", repo, "--repo", "splify2", "--pub", "proto.pub",
        "--key", "idx.sec", "--mirror", "https://127.0.0.1:1/", "--meta", "core-meta")


def plugin(*args, rc=0, **env):
    p = subprocess.run([binary, "plugin", *args, "--json"], env={**os.environ, **env},
                       capture_output=True, text=True, timeout=15)
    assert p.returncode in ((0, 1) if rc is None else (rc,)), (args, p.returncode, p.stdout, p.stderr)
    return json.loads(p.stdout)


class Daemon(socketserver.StreamRequestHandler):
    """Ответы сокета ядра до и после перечитывания плагинов."""
    def handle(self):
        cmd = self.rfile.readline().split()
        if cmd[0] == b"plugin-event":
            self.rfile.read(int(cmd[1]))
        mode = self.server.mode
        if cmd[0] == b"plugin-reload":
            self.server.reloads += 1
        refuse = mode == "reload" and cmd[0] == b"plugin-reload" and installed() == new
        reply = dict(code=int(refuse), stdout="{}", stderr="сбой reload" if refuse else "")
        if mode == "output" and cmd[0] == b"status":
            reply["stdout"] = json.dumps({"outputs": {"vpn": {"kind": "vless", "up": installed() != new}}})
        if mode in ("transient", "failed", "lost", "revived") and cmd[0] == b"status":
            # После предварительного reload помощник уже запустился, но сторож
            # ещё не вернул отказ. До и после обновления узел мёртв.
            active = self.server.reloads > 0 and installed()["vless"] == old["vless"]
            was_up = mode == "lost" or (mode == "revived" and self.server.reloads == 0)
            up = was_up or (mode == "transient" and active) or (mode == "failed" and not self.server.reloads)
            dead = not was_up and not (mode == "transient" and active)
            if mode == "lost" and installed()["vless"] == new["vless"]:
                dead = True
            reply["stdout"] = json.dumps({"outputs": {
                "loc_2p2num": dict(kind="vless", up=up, failed=dead),
                "other": dict(kind="vless", up=True)}})
        self.wfile.write(json.dumps(reply).encode() + b"\n")


@contextmanager
def daemon(mode):
    sock = str(base / "daemon.sock")
    with socketserver.UnixStreamServer(sock, Daemon) as server:
        server.mode = mode
        server.reloads = 0
        worker = threading.Thread(target=server.serve_forever, args=(0.02,))
        worker.start()
        try:
            yield sock
        finally:
            server.shutdown()
            worker.join()


def installed():
    return {k: v["version"] for k, v in json.loads(state.read_text())["plugins"].items()}


def configure(directory):
    base = Path.cwd() / directory
    for key in ("DIR", "ETC", "SEED", "TMP", "RUN", "KEEPD"):
        os.environ["STEER_PLUGIN_" + key] = str(base / key)
    return base, base / "ETC/state.json"


publish(old)
base, state = configure("initial")
cfg = base / "ETC/repos.d/splify2.json"
cfg.parent.mkdir(parents=True)
cfg.write_text(json.dumps(dict(id="splify2", official=True,
                               url=f"http://127.0.0.1:{port}/core/")))
for name in plugins:
    plugin("install", name, STEER_PLUGIN_CORE="2.4.9")
assert installed() == old
os.environ["STEER_PLUGIN_CORE"] = "2.4.10"
publish(new)
failed = 0
errors = {"reload": "сбой reload", "archive": "архива vless", "output": "выход vpn не поднялся"}
for mode, reason in errors.items():
    for target in ([], ["warpbox"]):
        base, state = configure(mode + ("-one" if target else "-all"))
        shutil.copytree("initial", base)
        seed = base / "SEED"
        shutil.copytree(repo, seed)
        if mode == "archive":
            # Обрыв установки последнего пакета ещё до общей проверки.
            shutil.rmtree(seed / "vless/2.4.10")
        with daemon(mode) as sock:
            result = plugin("migrate", rc=1, STEER_SOCKET=sock,
                            STEER_SPEC=str(base / "no-spec"), STEER_PLUGIN_TXN="kmod-tun")
        assert reason in result["error"], result
        assert installed() == old
        if mode == "output":
            assert new["vless"] in json.loads(state.read_text())["plugins"]["vless"]["bad_versions"]
        entry, = plugin("search", "warpbox")["plugins"]
        shown = [entry[k] for k in ("version", "latest", "installed_version", "compatible")]
        update = plugin("update", *target)
        expected = {**old, "warpbox": new["warpbox"], "net1": new["net1"]} if target else dict(new)
        if mode == "output":
            expected["vless"] = old["vless"]
        if (shown != ["2.4.10", "2.4.10", "2.4.9", True] or installed() != expected or
                {p["id"]: p["old"] for p in update["updated"]} !=
                {k: old[k] for k in new if expected[k] != old[k]}):
            print("FAIL", mode, target, shown, update, installed())
            failed += 1
            if target:
                plugin("install", "warpbox", "2.4.10")
                assert installed()["warpbox"] == new["warpbox"]
        else:
            for name, version in expected.items():
                assert json.loads((base / "DIR" / name / "plugin.json").read_text())["version"] == version
            print("PASS", mode, "update", *target)
def scenario(name):
    base, state = configure(name)
    shutil.copytree("initial", base)
    data = json.loads(state.read_text())
    data["auto_window"] = "00:00-24:00"
    return base, state, data


def check(label, ok, result):
    global failed
    if ok:
        print("PASS", label)
    else:
        failed += 1
        print("FAIL", label, result)


# Вся команда сравнивает со снимком до первого reload, даже когда
# update сначала обновляет библиотеку, а потом её зависимых.
for mode in ("transient", "failed", "lost", "revived"):
    for action in ("migrate", "update"):
        base, state, data = scenario(mode + "-" + action)
        if action == "migrate":
            shutil.copytree(repo, base / "SEED")
        with daemon(mode) as sock:
            result = plugin(action, rc=None, STEER_SOCKET=sock, STEER_SPEC=str(base / "no-spec"))
        bad = {k for k, v in json.loads(state.read_text())["plugins"].items() if v["bad_versions"]}
        if mode in ("lost", "revived"):
            check((mode, action), not result["ok"] and bad == {"vless"} and
                  installed()["vless"] == old["vless"], result)
        else:
            check((mode, action), result["ok"] and installed() == new and not bad, result)

# Реестр старого migrate: одна и та же причина записана всем, хотя выход
# только у vless. Нельзя стирать причины postinst и одиночные тайм-ауты.
timeout = "выход loc_2p2num не поднялся за 60 с — возвращена "
for label, target in (("retry-all", []), ("retry-one", ["warpbox"]), ("retry-lost", [])):
    base, state, data = scenario(label)
    for name in old:
        data["plugins"][name]["bad_versions"] = {new[name]: timeout + old[name], "3.0.0": "postinst вернул 3"}
    state.write_text(json.dumps(data))
    with daemon("revived" if label == "retry-lost" else "transient") as sock:
        result = plugin("update", *target, rc=None, STEER_SOCKET=sock)
    expected = {**old, "warpbox": new["warpbox"], "net1": new["net1"]} if target else dict(new)
    if label == "retry-lost":
        expected["vless"] = old["vless"]
        again = plugin("update", "vless")
        check("retry-once", not again["updated"], again)
    bad = {k: v["bad_versions"] for k, v in json.loads(state.read_text())["plugins"].items()}
    check(label, installed() == expected and all("3.0.0" in b for b in bad.values()) and
          {k for k in old if new[k] in bad[k]} == ({"vless"} if label == "retry-lost" else set()), result)

base, state, data = scenario("separate")
data["plugins"]["warpbox"]["bad_versions"] = {new["warpbox"]: timeout + old["warpbox"]}
data["plugins"]["vless"]["bad_versions"] = {new["vless"]: timeout.replace("60", "30") + old["vless"]}
state.write_text(json.dumps(data))
result = plugin("update", "warpbox")
check("separate", not result["updated"] and installed() == old, result)

# Сломанное зеркало не должно удерживать блокировку на повторных запросах.
for label in ("offline", "wrong304", "removed"):
    base, state, data = scenario(label)
    shutil.rmtree(base / "RUN")
    cfg = base / "ETC/repos.d/splify2.json"
    cfg.write_text(json.dumps(dict(id="splify2", official=True,
                                   url=f"http://127.0.0.1:{port}/{label}/")))
    if label == "removed":
        result = plugin("search", "warpbox")
        check(label, result["plugins"] and not cfg.exists(), result)
    else:
        result = plugin("update", rc=1)
        requests = Path(label + ".requests").stat().st_size
        check(label, requests == 1 and result["code"] == "plugin.index_download", requests)

# Минуты 60 не превращают ошибочное окно в круглосуточное.
base, state, data = scenario("bad-window")
data["auto_window"] = "00:00-23:60"
state.write_text(json.dumps(data))
zone = "UTC%+d" % (time.gmtime().tm_hour - 12)
result = plugin("update", "warpbox", "--auto", TZ=zone)
check("bad-window", result["waiting"] == 1 and installed() == old, result)

# Нельзя обойти запрет автообновления через зависимость другого плагина.
for label, props in (("manual", dict(auto_update=False)), ("pinned", dict(pinned=old["net1"])),
                     ("unsigned", dict(unsigned=True)), ("failed", dict(state="failed")),
                     ("external", dict(repo=None)), ("absent", None)):
    base, state, data = scenario(label)
    if props is None:
        del data["plugins"]["net1"]
        shutil.rmtree(base / "DIR/net1")
    else:
        data["plugins"]["net1"].update(props)
    state.write_text(json.dumps(data))
    before = installed()
    result = plugin("update", "warpbox", "--auto", rc=None)
    check(label, not result["updated"] and installed() == before, result)

# У версии из реестра может не оказаться файлов или она ждёт системного пакета.
for label in ("pending", "repair", "space", "ensure"):
    base, state, data = scenario(label)
    plugin("update", "net1")
    path = base / "DIR/net1/plugin.json"
    if label == "pending":
        data = json.loads(state.read_text())
        data["plugins"]["net1"]["state"] = "pending"
        state.write_text(json.dumps(data))
        result = plugin("update", "net1")
        check(label, json.loads(state.read_text())["plugins"]["net1"]["state"] == "enabled", result)
    else:
        path.unlink()
        if label == "space":
            result = plugin("install", "net1", rc=None, STEER_PLUGIN_FREE="0")
            check(label, result.get("code") == "plugin.no_space_root" and not path.exists(), result)
        else:
            result = plugin("ensure", "net1") if label == "ensure" else plugin("update", "warpbox")
            check(label, path.exists() and json.loads(path.read_text())["version"] == new["net1"], result)

# Установленной версии уже нет в индексе, а у новой не разрешаются зависимости.
base, state, data = scenario("downgrade")
plugin("update", "warpbox")
before = installed()
Path("core-dist/warpbox-2.4.10-all.s2p").unlink()
shutil.rmtree(repo)
publish({"warpbox": "2.4.11"}, "^9.0")
result = plugin("update", "warpbox", rc=None)
check("downgrade", result.get("code") == "plugin.dependency_failed" and installed() == before, result)
sys.exit(bool(failed))
