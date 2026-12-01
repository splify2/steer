#!/bin/sh
# Optional Linux gate: needs net/mount/PID namespaces, /dev/net/tun, ip, openssl and python3.
# Keep supplied executables and libraries outside /run: it is private tmpfs inside the fixture.
# Example: sudo sh "$0" /path/to/bin/hysteria2 /path/to/hysteria /path/to/net1/lib /path/to/crypto
# --worker-ready additionally needs cc, Linux filter headers and a dynamically linked net1 helper.
# Run once with "baseline" (reference behavior) and once with "candidate" (regression gate).
set -eu
usage() { echo "Usage: $0 [--worker-ready baseline|candidate] HELPER HY2_SERVER [LIBDIR ...]"; }
if [ "${1:-}" = --help ]; then usage; exit 0; fi
mode="" interposer=""
if [ "${1:-}" = --worker-ready ]; then
    case "${2:-}" in baseline|candidate) mode=$2;; *) usage >&2; exit 2;; esac
    interposer=$(realpath -e -- "$(dirname -- "$0")/hy2-worker-ready-netns.c")
    shift 2
fi
[ "$#" -ge 2 ] || { usage >&2; exit 2; }
helper=$(realpath -e -- "$1")
server=$(realpath -e -- "$2")
[ -f "$helper" ] && [ -x "$helper" ] && [ -f "$server" ] && [ -x "$server" ] ||
    { echo "HELPER and HY2_SERVER must be executables" >&2; exit 2; }
shift 2
libs=""
for dir do
    dir=$(realpath -e -- "$dir")
    [ -d "$dir" ] || { echo "Not a library directory: $dir" >&2; exit 2; }
    libs=${libs:+$libs:}$dir
done

# No named namespace, host routes, pkill, or persistent workspace. If interrupted, the private
# PID namespace dies with its init, including the stopped server; private /run holds all files.
exec unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private \
    python3 - "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" \
    "$helper" "$server" "$libs" "$mode" "$interposer" <<'PY'
import json
import os
import re
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

parent_net, parent_mnt, helper, server, libs, mode, interposer = sys.argv[1:]
if (os.getpid() != 1 or os.readlink("/proc/self/ns/net") == parent_net
        or os.readlink("/proc/self/ns/mnt") == parent_mnt
        or [name for _, name in socket.if_nameindex()] != ["lo"]):
    sys.exit("refusing to run outside a fresh isolated namespace")

# Unlike an ordinary process, namespace PID 1 ignores signals with default termination action.
def interrupted(signum, _frame):
    sys.exit(128 + signum)


for sig in (signal.SIGTERM, signal.SIGINT):
    signal.signal(sig, interrupted)
sp.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
sp.run(["ip", "link", "set", "lo", "up"], check=True)
port = 24433


def queued():
    # This namespace has only our loopback server on this port. Inspect its RX queue without
    # sending any readiness datagram of our own.
    for row in Path("/proc/net/udp").read_text().splitlines()[1:]:
        fields = row.split()
        if int(fields[1].split(":")[1], 16) == port:
            return int(fields[4].split(":")[1], 16)
    return -1


def stop(proc):
    proc.kill()  # SIGKILL works even if our server is still SIGSTOPped.
    proc.wait(timeout=5)


def wait_for(what, predicate, *children):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        for child in children:
            if child.poll() is not None:
                raise RuntimeError(f"{child.args[0]} exited ({child.returncode}) waiting for {what}")
        if predicate():
            return
        time.sleep(0.025)
    raise RuntimeError(f"timeout waiting for {what}")


def connected_clients():
    # Only the loopback server listens on this port in our netns. Identify its
    # connected clients by kernel inode, not by reusable fd or source port.
    return {int(f[9]) for f in map(str.split, Path("/proc/net/udp").read_text().splitlines()[1:])
            if f[2].endswith(f":{port:04X}")}


def watched_up(events):
    if (len(events) != 1 or events[0]["ev"] != "up" or events[0].get("dev") != "hy"
            or type(events[0].get("watch")) is not int or events[0]["watch"] != 1):
        raise RuntimeError(f"expected exactly one watched up after auth; got {events}")
    return events


def worker_gate(work, srv, cli, health, authenticated):
    log = work / "helper.log"
    marker = re.compile(rb"HY2_TEST_FILTERED inode=(\d+) mono=(\d+\.\d+)\n")

    def filtered():
        return marker.findall(log.read_bytes())

    def armed():
        early = health()
        if early:
            raise RuntimeError(f"health verdict while server stopped: {early}")
        marks = filtered()
        clients = connected_clients()
        return (len(marks) == 1 and len(clients) == 2 and int(marks[0][0]) in clients
                and b"HY2_TEST_REENTER\n" in log.read_bytes())

    wait_for("filtered probe and separate worker UDP sockets", armed, srv, cli)
    [(inode, stamp)] = filtered()
    probe, started = int(inode), float(stamp)
    [worker] = connected_clients() - {probe}
    before = health()
    print(f"{mode}: pre-auth, TUN up, server stopped, probe reentered; "
          f"probe inode={probe}, worker inode={worker}, health={before}", flush=True)
    if before or authenticated():
        raise RuntimeError("health verdict or worker ready before server release")
    srv.send_signal(signal.SIGCONT)

    def owns(inode):
        # Also check the fd table: disconnecting a leaked socket is not a close.
        for fd in Path(f"/proc/{cli.pid}/fd").iterdir():
            try:
                if os.readlink(fd) == f"socket:[{inode}]":
                    return True
            except FileNotFoundError:
                pass
        return False

    # Times are measured from entry into the real probe loop, not process launch.
    # The independent status snapshot can lag auth by 3s; do not time the event by it.
    seen = {}

    def observe():
        age = time.monotonic() - started
        ev = health()
        clients = connected_clients()
        if worker not in clients or clients - {worker, probe} or len(filtered()) != 1:
            raise RuntimeError(f"worker socket disappeared or a new connection was opened: {clients}")
        if ev:
            watched_up(ev)
            seen.setdefault("up", age)
        if probe not in clients and not owns(probe):
            seen.setdefault("closed", age)
        if authenticated():
            seen.setdefault("status", age)
            if not ev and probe in clients and owns(probe):
                seen.setdefault("worker_up_probe_pending", age)
        elif "status" in seen:
            raise RuntimeError("worker lost authenticated status")
        if mode == "candidate" and age >= 6 and not {"closed", "up"} <= seen.keys():
            raise RuntimeError(f"worker did not supersede the 8s probe by 6s: {seen}, health={ev}")
        return {"up", "closed", "status"} <= seen.keys()

    wait_for(f"{mode} watched up, worker auth and probe close", observe, srv, cli)
    if mode == "baseline":
        if ("worker_up_probe_pending" not in seen or
                not all(7.5 <= seen[k] <= 10 for k in ("closed", "up"))):
            raise RuntimeError(f"baseline did not wait for the pending probe: {seen}")
    elif max(seen["up"], seen["closed"]) >= 6:
        raise RuntimeError(f"candidate missed pre-expiry window: {seen}")

    # Stay alive past the original deadline, not just until the first up. A stale
    # completion must neither repeat up nor turn the healthy worker down.
    wait_for("end of post-deadline observation", lambda: observe() and
             time.monotonic() >= started + 10, srv, cli)
    print(f"PASS {mode}: {', '.join(f'{k}={v:.3f}s' for k, v in seen.items())}; "
          f"through 10s health={watched_up(health())}", flush=True)


def gate(work, stack):
    env = {"PATH": os.environ["PATH"], "HOME": str(work), "TMPDIR": str(work)}
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
           cwd=work, env=env, check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
    (work / "server.yaml").write_text(f"listen: 127.0.0.1:{port}\n"
                                      "tls: {cert: cert.pem, key: key.pem}\n"
                                      "auth: {type: password, password: local-only}\n")
    (work / "sub").write_text(f"hysteria2://local-only@127.0.0.1:{port}/?insecure=1#local\n")
    (work / "conf").write_text(json.dumps({
        "api": "1.5", "plugin": {"id": "hysteria2", "version": "fixture"},
        "output": {"name": "hy", "kind": "tunnel:hysteria2", "device": "hy",
                   "keys": {"subscription": str(work / "sub"), "nodes": [0], "insecure": True},
                   "mark": "0x00100000", "mark_mask": "0x0ff00000", "table": 100, "tcp_port": 9480,
                   "sock_mark": "0", "sock_mark_required": False, "ipv6": False},
        "paths": {"plugin_state": str(work)}}))

    def launch(args, label, child_env, pass_fds=()):
        log = stack.enter_context((work / f"{label}.log").open("wb"))
        proc = sp.Popen(args, cwd=work, env=child_env, stdin=sp.DEVNULL, stdout=log,
                        stderr=sp.STDOUT, pass_fds=pass_fds)
        stack.callback(stop, proc)
        return proc

    srv = launch([server, "server", "-c", "server.yaml"], "server", env)
    wait_for("server socket", lambda: queued() == 0, srv)
    srv.send_signal(signal.SIGSTOP)
    wait_for("server stopped", lambda: os.WIFSTOPPED(os.waitpid(
        srv.pid, os.WUNTRACED | os.WNOHANG)[1]), srv)

    r, w = os.pipe2(os.O_NONBLOCK)
    stack.callback(os.close, r)
    client_env = dict(env, STEER_EVENT_FD=str(w), STEER_TUN_THREADS="1")
    if mode:
        so = work / "probe.so"
        sp.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                interposer, "-o", str(so), "-ldl"], cwd=work, env=env, check=True, timeout=30)
        client_env.update(LD_PRELOAD=str(so), STEER_TUN_SPARES="0")
    if libs:
        client_env["LD_LIBRARY_PATH"] = libs
    try:
        cli = launch([helper, "hysteria2", "hy", "--conf", str(work / "conf")],
                     "helper", client_env, (w,))
    finally:
        os.close(w)
    events = bytearray()

    def health():
        while True:
            try:
                chunk = os.read(r, 65536)
            except BlockingIOError:
                break
            if not chunk:
                raise RuntimeError("helper closed the event pipe")
            events.extend(chunk)
        # evline writes one complete JSON line per atomic pipe write.
        return [e for e in map(json.loads, events.splitlines()) if e["ev"] in ("up", "down")]

    def tun_up():
        links = json.loads(sp.check_output(["ip", "-j", "link", "show", "up"]))
        return any(link["ifname"] == "hy" for link in links)

    wait_for("TUN up and QUIC datagram queued", lambda: queued() > 0 and tun_up(), srv, cli)
    status = work / "hy.status.json"  # Atomic helper snapshot, independent of the watch event.

    def authenticated():
        return status.is_file() and json.loads(status.read_text()).get("up") is True

    if mode:
        worker_gate(work, srv, cli, health, authenticated)
        return
    before = health()
    print(f"pre-auth: server stopped, {queued()} bytes queued, TUN up; health={before}", flush=True)
    if before:
        raise RuntimeError("health verdict before the server could authenticate")

    srv.send_signal(signal.SIGCONT)
    wait_for("authenticated worker", authenticated, srv, cli)
    wait_for("helper health event", health, srv, cli)
    print(f"PASS post-auth: authenticated worker; health={watched_up(health())}")


with tempfile.TemporaryDirectory(prefix="hy2-ready-", dir="/run") as tmp:
    work = Path(tmp)
    try:
        with ExitStack() as stack:
            gate(work, stack)
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as exc:
        for log in sorted(work.glob("*.log")):
            print(f"{log.name}:\n{log.read_text(errors='replace')[-2000:]}", file=sys.stderr)
        sys.exit(f"FAIL: {exc}")
PY
