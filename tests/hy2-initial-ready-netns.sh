#!/bin/sh
# Optional Linux gate: needs net/mount/PID namespaces, /dev/net/tun, ip, openssl and python3.
# Keep supplied executables and libraries outside /run: it is private tmpfs inside the fixture.
# Example: sudo sh "$0" /path/to/bin/hysteria2 /path/to/hysteria /path/to/net1/lib /path/to/crypto
# --worker-ready additionally needs cc, Linux filter headers and a dynamically linked net1 helper.
# --recover: baseline = serial current probe after 15s, stagger = 15s then race,
# early (candidate) = one early race; deny = refuse spare auth, including a real retry.
set -eu
usage() {
    echo "Usage: $0 [--worker-ready {baseline|candidate} | --recover {baseline|stagger|early|candidate|deny}] HELPER HY2_SERVER [LIBDIR ...]"
}
if [ "${1:-}" = --help ]; then usage; exit 0; fi
mode="" interposer=""
if [ "${1:-}" = --worker-ready ]; then
    case "${2:-}" in baseline|candidate) mode=$2;; *) usage >&2; exit 2;; esac
    interposer=$(realpath -e -- "$(dirname -- "$0")/hy2-worker-ready-netns.c")
    shift 2
elif [ "${1:-}" = --recover ]; then
    case "${2:-}" in candidate) mode=recover-early;; baseline|stagger|early|deny) mode=recover-$2;; *) usage >&2; exit 2;; esac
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
import http.server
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


def queued(listen_port=port):
    # This namespace has only our loopback server on this port. Inspect its RX queue without
    # sending any readiness datagram of our own.
    for row in Path("/proc/net/udp").read_text().splitlines()[1:]:
        fields = row.split()
        if int(fields[1].split(":")[1], 16) == listen_port:
            return int(fields[4].split(":")[1], 16)
    return -1


def stop(proc):
    proc.kill()  # SIGKILL works even if our server is still SIGSTOPped.
    proc.wait(timeout=5)


def wait_for(what, predicate, *children, timeout=12):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for child in children:
            if child.poll() is not None:
                raise RuntimeError(f"{child.args[0]} exited ({child.returncode}) waiting for {what}")
        if predicate():
            return
        time.sleep(0.025)
    raise RuntimeError(f"timeout waiting for {what}")


def connected_clients(listen_port=port):
    # Only the loopback server listens on this port in our netns. Identify its
    # connected clients by kernel inode, not by reusable fd or source port.
    return {int(f[9]) for f in map(str.split, Path("/proc/net/udp").read_text().splitlines()[1:])
            if f[2].endswith(f":{listen_port:04X}")}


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
    recovery = mode.startswith("recover-")
    sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
           cwd=work, env=env, check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL, timeout=15)
    subscription = f"hysteria2://local-only@127.0.0.1:{port}/?insecure=1#local\n"
    keys = {"subscription": str(work / "sub"), "nodes": [0], "insecure": True}
    if recovery:
        subscription += f"hysteria2://local-only@127.0.0.1:{port + 1}/?insecure=1#spare\n"
        keys.update(nodes=[0, 1], interval=1, silence=5)
    (work / "sub").write_text(subscription)
    (work / "conf").write_text(json.dumps({
        "api": "1.5", "plugin": {"id": "hysteria2", "version": "fixture"},
        "output": {"name": "hy", "kind": "tunnel:hysteria2", "device": "hy",
                   "keys": keys,
                   "mark": "0x00100000", "mark_mask": "0x0ff00000", "table": 100, "tcp_port": 9480,
                   "sock_mark": "0", "sock_mark_required": False, "ipv6": False},
        "paths": {"plugin_state": str(work)}}))

    def launch(args, label, child_env, pass_fds=()):
        log = stack.enter_context((work / f"{label}.log").open("wb"))
        proc = sp.Popen(args, cwd=work, env=child_env, stdin=sp.DEVNULL, stdout=log,
                        stderr=sp.STDOUT, pass_fds=pass_fds)
        stack.callback(stop, proc)
        return proc

    def serve(name, listen_port, auth):
        config = work / f"{name}.yaml"
        config.write_text(f"listen: 127.0.0.1:{listen_port}\n"
                          "tls: {cert: cert.pem, key: key.pem}\n"
                          f"auth: {auth}\n")
        proc = launch([server, "server", "-c", str(config)], name, env)
        wait_for(f"{name} socket", lambda: queued(listen_port) >= 0, proc)
        return proc

    def pause(proc):
        proc.send_signal(signal.SIGSTOP)
        wait_for("server stopped", lambda: os.WIFSTOPPED(os.waitpid(
            proc.pid, os.WUNTRACED | os.WNOHANG)[1]), proc)

    srv = serve("server", port, "{type: password, password: local-only}")
    if recovery:
        # A listening UDP socket and even a completed handshake are not /auth.
        # The independent Hysteria server awaits this HTTP verdict before 233.
        class Auth(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.connection.settimeout(4)
                n = int(self.headers["Content-Length"])
                if (self.path != "/auth" or not 0 < n <= 4096 or
                        json.loads(self.rfile.read(n)).get("auth") != "local-only"):
                    raise ValueError("unexpected authentication request")
                time.sleep(.4)
                if cli.poll() is not None or [e["ev"] for e in health()] != ["up", "down"]:
                    raise RuntimeError("helper switched before the spare's auth verdict")
                body = (b'{"ok":false}' if mode == "recover-deny"
                        else b'{"ok":true,"id":"verified-spare"}')
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                self.server.verdicts += 1

            def log_message(self, *_):
                pass

        class AuthServer(http.server.HTTPServer):
            def handle_error(self, *_):
                raise  # Don't let socketserver hide a failed assertion in the synchronous handler.

        auth = stack.enter_context(AuthServer(("127.0.0.1", 0), Auth))
        auth.verdicts = 0
        auth.timeout = 5
        url = f"http://127.0.0.1:{auth.server_port}/auth"
    else:
        pause(srv)

    r, w = os.pipe2(os.O_NONBLOCK)
    stack.callback(os.close, r)
    client_env = dict(env, STEER_EVENT_FD=str(w), STEER_TUN_THREADS="1")
    if interposer:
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
                if recovery and cli.poll() is not None:
                    break  # Expected only for a confirmed switch via the supervisor.
                raise RuntimeError("helper closed the event pipe")
            events.extend(chunk)
        # evline writes one complete JSON line per atomic pipe write.
        return [e for e in map(json.loads, events.splitlines()) if e["ev"] in ("up", "down")]

    def tun_up():
        links = json.loads(sp.check_output(["ip", "-j", "link", "show", "up"]))
        return any(link["ifname"] == "hy" for link in links)

    status = work / "hy.status.json"  # Atomic helper snapshot, independent of the watch event.

    def authenticated():
        return status.is_file() and json.loads(status.read_text()).get("up") is True

    if recovery:
        wait_for("authenticated primary and watched up", lambda: authenticated() and health(), srv, cli)
        watched_up(health())
        # A detached loser from the startup race must not supply our first datagram.
        wait_for("startup sockets to spare drained", lambda: not connected_clients(port + 1), srv, cli)
        spare = serve("spare", port + 1, f'{{type: http, http: {{url: "{url}"}}}}')
        pause(spare)
        stop(srv)
        bad = serve("reject", port, "{type: password, password: wrong-password}")
        pause(bad)  # No race between observing DOWN and stopping the current endpoint.
        wait_for("confirmed down with current endpoint silent", lambda: any(e["ev"] == "down" for e in health()),
                 bad, cli, timeout=50)
        down = time.monotonic()
        wait_for("first UDP datagram at stopped spare", lambda: queued(port + 1) > 0,
                 spare, cli, timeout=35)
        delay = time.monotonic() - down
        if cli.poll() is not None or [e["ev"] for e in health()] != ["up", "down"]:
            raise RuntimeError("helper switched without successful spare authentication")
        spare.send_signal(signal.SIGCONT)
        auth.handle_request()
        if not auth.verdicts:
            raise RuntimeError("spare did not request an auth verdict")
        windows = {"recover-baseline": (18, 35), "recover-stagger": (14, 18), "recover-early": (0, 4)}
        if mode in windows and not windows[mode][0] <= delay < windows[mode][1]:
            raise RuntimeError(f"{mode}: first spare datagram after {delay:.3f}s")
        if mode == "recover-deny":
            end = time.monotonic() + 55
            auth.timeout = .1
            while auth.verdicts < 2:
                if cli.poll() is not None or [e["ev"] for e in health()] != ["up", "down"]:
                    raise RuntimeError("rejected spare auth was treated as successful")
                if spare.poll() is not None or time.monotonic() >= end:
                    raise RuntimeError("no second spare auth attempt")
                auth.handle_request()
            # Observe after the final response too. Service any honest extra retries.
            settle = time.monotonic() + 6
            while time.monotonic() < settle:
                auth.handle_request()
                if cli.poll() is not None or [e["ev"] for e in health()] != ["up", "down"]:
                    raise RuntimeError("late exit or up after rejection")
            if spare.poll() is not None or "client connected" in (work / "spare.log").read_text():
                raise RuntimeError("spare died or unexpectedly accepted a denied attempt")
            print(f"PASS {mode}: down→spare {delay:.3f}s, {auth.verdicts} auth denials, no exit or up")
            return
        wait_for("exit to supervisor", lambda: cli.poll() is not None, spare)
        exit_delay = time.monotonic() - down
        if cli.returncode or [e["ev"] for e in health()] != ["up", "down"]:
            raise RuntimeError("no confirmed spare switch or the old helper claimed up")
        wait_for("server accepted spare", lambda: "client connected" in (work / "spare.log").read_text(), spare)
        print(f"PASS {mode}: down→spare {delay:.3f}s, down→exit {exit_delay:.3f}s; no early up")
        return
    wait_for("TUN up and QUIC datagram queued", lambda: queued() > 0 and tun_up(), srv, cli)
    if interposer:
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
