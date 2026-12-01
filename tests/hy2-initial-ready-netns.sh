#!/bin/sh
# Optional Linux gate: needs net/mount/PID namespaces, /dev/net/tun, ip, openssl and python3.
# Keep supplied executables and libraries outside /run: it is private tmpfs inside the fixture.
# Example: sudo sh "$0" /path/to/bin/hysteria2 /path/to/hysteria /path/to/net1/lib /path/to/crypto
set -eu
usage() { echo "Usage: $0 HELPER HY2_SERVER [LIBDIR ...]"; }
if [ "${1:-}" = --help ]; then usage; exit 0; fi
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
    python3 - "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)" "$helper" "$server" "$libs" <<'PY'
import json
import os
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

parent_net, parent_mnt, helper, server, libs = sys.argv[1:]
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
    before = health()
    print(f"pre-auth: server stopped, {queued()} bytes queued, TUN up; health={before}", flush=True)
    if before:
        raise RuntimeError("health verdict before the server could authenticate")

    srv.send_signal(signal.SIGCONT)
    status = work / "hy.status.json"  # Atomic helper snapshot, independent of the watch event.
    wait_for("authenticated worker", lambda: status.is_file() and
             json.loads(status.read_text()).get("up") is True, srv, cli)
    wait_for("helper health event", health, srv, cli)
    after = health()
    if (len(after) != 1 or after[0]["ev"] != "up" or after[0].get("dev") != "hy"
            or type(after[0].get("watch")) is not int or after[0]["watch"] != 1):
        raise RuntimeError(f"expected exactly one watched up after auth; got {after}")
    print(f"PASS post-auth: authenticated worker; health={after}")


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
