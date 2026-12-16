#!/bin/sh
# Offline Linux integration gate. Inputs must be outside /run. PKG is a build-libs.sh
# shared layout; only manifests/schemas come from the checkout, never fixture executables.
# Needs root, namespace support, TUN, nftables, iproute2, strace, openssl, curl and Python 3.
# Run each case separately; redirect stdout/stderr to retain evidence. No service, downloads,
# host netns names or persistent state. All PIDs in the output are namespace-local.
set -eu
usage() { echo "Usage: $0 positive|negative PKG HY2_SERVER"; }
if [ "${1:-}" = --help ]; then usage; exit 0; fi
[ "$#" = 3 ] || { usage >&2; exit 2; }
case "$1" in positive|negative) ;; *) usage >&2; exit 2;; esac
root=$(cd "$(dirname "$0")/.." && pwd)
pkg=$(realpath -e -- "$2"); server=$(realpath -e -- "$3")
exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 HOME=/run TMPDIR=/tmp \
    unshare --net --mount --pid --fork --kill-child --mount-proc --propagation private \
    python3 -Bu - "$1" "$pkg" "$server" "$root" "$(readlink /proc/self/ns/net)" \
    "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/pid)" <<'PY'
import ast
import hashlib
import http.server
import json
import os
import re
import select
import shutil
import signal
import socket
import subprocess as sp
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

mode, source, oracle, root, *parent = sys.argv[1:]
ns = [os.readlink('/proc/self/ns/' + k) for k in ('net', 'mnt', 'pid')]
if (os.getpid() != 1 or any(a == b for a, b in zip(ns, parent)) or
        [name for _, name in socket.if_nameindex()] != ['lo']):
    sys.exit('refusing to run outside fresh net/mount/PID namespaces')
for sig in (signal.SIGTERM, signal.SIGINT):
    signal.signal(sig, lambda s, _: sys.exit(128 + s))

work = Path('/run/gate'); plugins = work / 'plugins'; source = Path(source)
exe = work / 'steerd'; helper = plugins / 'hysteria2/bin/hysteria2'
state = Path('/var/lib/steer'); etc = Path('/etc/steer'); ctl = etc / 'steer.sock'
target = '203.0.113.7'; peer = '192.0.2.2'; port = 24433
lan = ['ip', 'netns', 'exec', 'lan']; spare = ['ip', 'netns', 'exec', 'spare']
started = time.monotonic()


def note(label, **fields):
    print(json.dumps(dict(t=round(time.monotonic()-started, 3), stage=label, **fields)))


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def run(*args, **kw):
    return sp.run(args, timeout=15, check=True, **kw)


def launch(label, args, **kw):
    with (work / (label + '.log')).open('wb') as log:
        return sp.Popen(args, stdout=log, stderr=sp.STDOUT, stdin=sp.DEVNULL, **kw)


def wait(label, predicate, timeout=12):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        result = predicate()
        if result:
            return result
        time.sleep(.05)
    raise RuntimeError('timeout: ' + label)


def setup():
    run('mount', '-t', 'tmpfs', 'tmpfs', '/run')
    work.mkdir(mode=0o700); os.chdir(work)
    paths = [source / 'steerd', source / 'plugins/net1/lib/libs2p-net.so.1',
             source / 'plugins/hysteria2/bin/hysteria2']
    for lib in ('libsteer', 'libsteer-ngtcp2', 'libsteer-wolfssl'):
        matches = sorted(source.glob(lib + '.so.*'))
        require(matches, f'{lib} missing from package (no system-library fallback)')
        paths.extend(matches)
    for path in paths:
        dest = work / path.relative_to(source)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, dest)
        note('package', file=str(path.relative_to(source)), sha256=hashlib.sha256(dest.read_bytes()).hexdigest())
    shutil.copy2(oracle, 'oracle')
    note('oracle', sha256=hashlib.sha256(Path('oracle').read_bytes()).hexdigest())
    for name in ('net1', 'hysteria2'):
        meta = Path(root) / 'plugins' / name
        (plugins / name / 'plugin.json').write_text((meta / 'plugin.json').read_text().replace(
            '@VERSION@', (Path(root) / 'VERSION').read_text().strip()))
    shutil.copytree(Path(root) / 'plugins/hysteria2/kinds', plugins / 'hysteria2/kinds')
    for dest in ('/etc', '/var', '/tmp'):
        run('mount', '-t', 'tmpfs', 'tmpfs', dest)
    Path('/var/run').symlink_to('/run'); Path('/etc/mtab').symlink_to('/proc/mounts')
    run('mount', '-t', 'sysfs', '-o', 'ro', 'sysfs', '/sys')
    etc.mkdir(); state.mkdir(parents=True)
    run('ip', 'link', 'set', 'lo', 'up')
    for name, dev, prefix in [('lan', 'br-lan', '10.17.0'), ('spare', 'underlay', '192.0.2')]:
        run('ip', 'netns', 'add', name)
        run('ip', 'link', 'add', dev, 'type', 'veth', 'peer', 'name', 'eth0', 'netns', name)
        run('ip', 'addr', 'add', prefix+'.1/24', 'dev', dev)
        run('ip', 'link', 'set', dev, 'up')
        run('ip', '-n', name, 'addr', 'add', prefix+'.2/24', 'dev', 'eth0')
        for iface in ('lo', 'eth0'):
            run('ip', '-n', name, 'link', 'set', iface, 'up')
    run('ip', '-n', 'lan', 'route', 'add', target+'/32', 'via', '10.17.0.1')
    run('ip', '-n', 'spare', 'addr', 'add', target+'/32', 'dev', 'lo')
    # Even a stray route towards underlay cannot deliver plaintext to the origin.
    run(*spare, 'nft', '-f', '-', input=(f'table inet guard {{ chain in {{ type filter hook input '
        f'priority -100; policy accept; iifname != "lo" ip daddr {target} tcp dport 8080 drop;\n}}\n}}\n').encode())
    Path('/proc/sys/net/ipv4/ip_forward').write_text('1\n')
    (etc/'sub').write_text(''.join(f'hysteria2://fixture@{ip}:{port}/?insecure=1#{name}\n'
                                   for ip, name in [('127.0.0.1', 'primary'), (peer, 'spare')]))
    (etc/'targets').write_text(target+'/32\n')
    (etc/'spec.yaml').write_text('''version: 2
lan: { devices: [br-lan] }
lists: { targets: { prefixes_file: /etc/steer/targets } }
outputs:
  hy: { kind: tunnel, protocol: hysteria2, subscription: /etc/steer/sub, nodes: [0, 1], interval: 5, silence: 5 }
rules: [{ name: download, to: targets, out: hy }]
''')
    run('openssl', 'req', '-config', '/dev/null', '-x509', '-newkey', 'ec', '-pkeyopt',
        'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1', '-subj', '/CN=fixture',
        '-keyout', 'key.pem', '-out', 'cert.pem', stderr=sp.DEVNULL)


def server(name, ip, auth, ns):
    config = work / (name+'.yaml')
    config.write_text(f'listen: {ip}:{port}\ntls: {{cert: {work}/cert.pem, key: {work}/key.pem}}\nauth: {auth}\n')
    proc = launch(name, [*ns, work/'oracle', 'server', '-c', config])
    wait(name+' UDP listen', lambda: 'server up and running' in (work/(name+'.log')).read_text())
    return proc


# Observe the real pipe at the receiving end: ctl helper-up deliberately omits watch and PID.
# strace traces only steerd's reads (not its children); /proc/PID/fd/3 identifies each pipe.
def pipe_events(pipe):
    pattern = r'read\(\d+<' + re.escape(pipe) + r'>, ("(?:\\.|[^"\\])*"), \d+\)\s+= (\d+)'
    data = bytearray()
    for literal, n in re.findall(pattern, Path('reads').read_text(errors='replace')):
        chunk = ast.literal_eval('b'+literal)
        require(len(chunk) == int(n), 'truncated strace record')
        data.extend(chunk)
    events = [e for line in data.split(b'\n')[:-1] if (e := json.loads(line))['ev'] in ('up', 'down')]
    for event in events:
        if event['ev'] == 'up':
            require(type(event.get('watch')) is int and event['watch'] == 1, f'unwatched up: {event}')
    return events


def child(daemon):
    for p in Path(f'/proc/{daemon}/task/{daemon}/children').read_text().split():
        proc = Path('/proc')/p
        try:
            if (proc/'exe').resolve(strict=True) == helper and b'hysteria2\x00hy\x00' in (proc/'cmdline').read_bytes():
                return int(p), os.readlink(proc/'fd/3')
        except FileNotFoundError:
            pass


def connection(cmd):
    sock = socket.socket(socket.AF_UNIX); sock.settimeout(3); sock.connect(str(ctl))
    sock.sendall((cmd+'\n').encode()); sock.shutdown(socket.SHUT_WR)
    return sock


def helper_state():
    with connection('helper hy') as sock, sock.makefile('rb') as f:
        reply = json.loads(f.readline()); require(reply['code'] == 0, reply)
        return json.loads(reply['stdout'])


def auth_socket(pid, addr):
    # Match the independent server's observed QUIC client address to a live fd,
    # not just to a PID sampled near the time of the request.
    host, srcport = addr.rsplit(':', 1)
    def endpoint(ip, port):
        return f'{int.from_bytes(socket.inet_aton(ip), sys.byteorder):08X}:{int(port):04X}'
    files = list(map(str.split, Path('/proc/net/udp').read_text().splitlines()[1:]))
    inodes = {f'socket:[{f[9]}]' for f in files
              if f[1:3] == [endpoint(host, srcport), endpoint(peer, port)]}
    for fd in Path(f'/proc/{pid}/fd').iterdir():
        try:
            sock = os.readlink(fd)
            if sock in inodes:
                return sock
        except FileNotFoundError:
            pass
    raise RuntimeError(f'{pid} does not own the spare auth connection from {addr}')


class Backend(http.server.HTTPServer):
    count = 0
    error = None
    check_down = None

    def __init__(self, addr, handler):
        super().__init__(addr, handler)
        self.sockets = set()

    def pending(self, timeout):
        require(select.select([self], [], [], timeout)[0], 'timeout waiting for spare /auth')

    def handle_error(self, *_):
        self.error = sys.exc_info()[1]
        raise  # Do not let socketserver turn a failed assertion into an auth rejection.


# Observe the pending generation before letting the real server issue its
# Hysteria auth response. For negative retries also check DOWN before every reply.
class Auth(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.connection.settimeout(4)
        n = int(self.headers['Content-Length'])
        require(self.path == '/auth' and self.client_address[0] == peer and 0 < n <= 4096, 'invalid /auth')
        req = json.loads(self.rfile.read(n))
        require(req['auth'] == 'fixture', 'wrong credential at spare')
        sock = auth_socket(self.server.pid, req['addr'])
        if self.server.check_down is not None:
            require(self.server.check_down(), 'exit/up before spare retry auth verdict')
        ok = mode == 'positive'
        body = json.dumps({'ok': ok, 'id': 'verified-spare'}).encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body)))
        self.end_headers(); self.wfile.write(body)
        self.server.count += 1
        self.server.sockets.add(sock)
        note('spare-/auth', request=self.server.count, pid=self.server.pid, addr=req['addr'], socket=sock, ok=ok)

    def log_message(self, *_):
        pass


def denied_get(auth, fetch, still_down):
    # A recovery probe may have just 1 s for /auth. Don't leave its POST in
    # the listener backlog for the duration of a blocking LAN GET; the UDP
    # socket we need for attribution would already be gone when we accept it.
    # Keep state/pipe observations on this thread, not in the curl worker.
    auth.check_down = still_down
    with ThreadPoolExecutor(max_workers=1) as jobs:
        get = jobs.submit(fetch)
        start = time.monotonic()
        while not get.done() or len(auth.sockets) < 2 or time.monotonic() < start + 6:
            left = start + 55 - time.monotonic()
            require(left > 0, 'timeout waiting for a distinct spare auth retry during LAN GET observation')
            if select.select([auth], [], [], min(.05, left))[0]:
                auth.handle_request()
        return get.result()


def gate():
    setup()
    body = hashlib.shake_256(b'hy2-supervised-fresh-get').digest(256*1024)
    want = hashlib.sha256(body).hexdigest()
    Path('www').mkdir(); Path('www/body').write_bytes(body)
    origin = launch('origin', [*spare, sys.executable, '-u', '-m', 'http.server', '8080', '--bind',
                               target, '--directory', work/'www'])
    wait('origin listening', lambda: 'Serving HTTP' in Path('origin.log').read_text())
    url = f'http://{target}:8080/body'
    head = run(*spare, 'curl', '-q', '--noproxy', '*', '-fsSI', '--max-time', '3', url,
               stdout=sp.PIPE).stdout
    require(f'Content-Length: {len(body)}'.encode() in head.splitlines(), 'unhealthy control origin')
    auth = Backend(('192.0.2.1', 0), Auth)
    primary = server('primary', '127.0.0.1', '{type: password, password: fixture}', [])
    primary.send_signal(signal.SIGSTOP); os.waitpid(primary.pid, os.WUNTRACED)
    env = dict(os.environ, LD_LIBRARY_PATH=str(work), STEER_PLUGINS_ROOT=str(plugins),
               STEER_TUN_THREADS='1', STEER_TUN_SPARES='0')
    tracer = launch('daemon', ['strace', '-qq', '-y', '-s', '16384', '-e', 'trace=read', '-o', 'reads',
        exe, 'daemon', '--watch', '--supervise', '--apply', '--spec', etc/'spec.yaml',
        '--state-dir', state, '--socket', ctl], env=env)
    wait('control socket', ctl.is_socket)
    with connection('subscribe') as sub, sub.makefile('rb', buffering=0) as stream:
        ack = json.loads(stream.readline()); require(ack['cmd'] == 'subscribe' and ack['code'] == 0, ack)
        received = []; pending = bytearray()
        sub.setblocking(False)
        def notices():
            while True:
                try:
                    chunk = sub.recv(65536)
                except BlockingIOError:
                    break
                require(chunk, 'steerd closed the subscription')
                pending.extend(chunk)
                while b'\n' in pending:
                    line, _, rest = pending.partition(b'\n'); pending[:] = rest
                    event = json.loads(line)
                    if event.get('out') == 'hy' and event.get('helper') == 'hysteria2':
                        received.append(event['ev']); note('ctl', event=event)
            return received
        daemon = wait('traced steerd', lambda: next((int(p) for p in Path(
            f'/proc/{tracer.pid}/task/{tracer.pid}/children').read_text().split()
            if Path('/proc', p, 'exe').resolve() == exe), None))
        old = wait('supervised child', lambda: child(daemon))
        primary.send_signal(signal.SIGCONT)
        status = state/'plugin/hysteria2/hy.status.json'
        def ready(pid, node):
            s = json.loads(status.read_text()) if status.is_file() else {}
            return s.get('pid') == pid and s.get('node') == node and s.get('up') is True
        wait('primary up', lambda: notices() == ['helper-up'] and ready(old[0], 'primary'))
        conf = json.loads((status.parent/'hy.json').read_text())
        up = {'ev':'up', 'watch':1, 'dev':conf['output']['device']}
        require(pipe_events(old[1]) == [up] and helper_state()['restarts'] == 0, 'not first watched up')
        note('primary', daemon=daemon, pid=old[0], pipe=old[1], health=[up])
        srv = server('spare', peer, f'{{type: http, http: {{url: "http://192.0.2.1:{auth.server_port}/auth"}}}}', spare)
        primary.kill(); primary.wait(timeout=5)
        reject = server('reject', '127.0.0.1', '{type: password, password: incorrect}', [])
        # A/B needs the same silent current endpoint at entry to the recovery race;
        # the early helper need not wait for this observer after publishing DOWN.
        reject.send_signal(signal.SIGSTOP); os.waitpid(reject.pid, os.WUNTRACED)
        down = ['helper-up', 'helper-down']
        wait('confirmed primary DOWN', lambda: notices() == down, 50)
        auth.pending(35)
        def still_down():
            st = helper_state()
            return (child(daemon) == old and st['running'] and not st['up'] and st['restarts'] == 0
                    and notices() == down and [e['ev'] for e in pipe_events(old[1])] == ['up','down'])
        require(still_down(), 'exit/up before spare auth verdict')
        note('recovery-auth-pending', pid=old[0], health=pipe_events(old[1]))
        auth.pid = old[0]
        auth.handle_request()
        if mode == 'positive':
            auth.pending(25)
            new = child(daemon)
            require(new and new[0] != old[0] and new[1] != old[1] and not Path(f'/proc/{old[0]}').exists(),
                    f'not a new supervised PID/pipe: {old} -> {new}')
            require(notices() == down and not pipe_events(new[1]), 'new up before new auth verdict')
            restart = helper_state()
            require(restart['running'] and not restart['up'] and restart['restarts'] == 1 and
                    restart.get('last_down_code') == 'supd.exited' and restart['last_down_args'] == {'1':'0'},
                    f'unexpected cause of restart: {restart}')
            note('replacement-auth-pending', pid=new[0], pipe=new[1], state=restart)
            auth.pid = new[0]
            auth.handle_request()
            threading.Thread(target=auth.serve_forever, daemon=True).start()  # worker(s) on the spare
            wait('new helper up on spare', lambda: notices() == down+['helper-up'] and ready(new[0], 'spare'))
        # A new LAN socket, no retries or proxy; only the spare can open a local connection to the origin.
        def fetch():
            return sp.run([*lan, 'curl', '-q', '--noproxy', '*', '-fsS', '--max-time', '6',
                           '-o', 'received', '-w', '%{http_code}', url], capture_output=True, timeout=10)
        got = fetch() if mode == 'positive' else denied_get(auth, fetch, still_down)
        data = Path('received').read_bytes() if Path('received').exists() else b''
        sha = hashlib.sha256(data).hexdigest(); code = got.stdout.decode()
        note('fresh-GET', curl=got.returncode, http=code, bytes=len(data), sha256=sha, expected_sha256=want)
        # Observe beyond a normal 5s watch tick; denied_get also requires a fresh UDP socket on retry.
        if mode == 'positive':
            time.sleep(6)
            require(got.returncode == 0 and code == '200' and len(data) == len(body) and sha == want, 'bad GET')
            gets = [s for s in Path('origin.log').read_text().splitlines() if '"GET ' in s]
            require(len(gets) == 1 and gets[0].startswith(target+' ') and '"GET /body HTTP/1.1" 200' in gets[0],
                    f'GET did not originate on spare: {gets}')
            note('origin', request=gets[0])
            st = helper_state(); health = pipe_events(new[1])
            require(child(daemon) == new and st['up'] and st['restarts'] == 1 and ready(new[0], 'spare')
                    and notices() == down+['helper-up'] and health == [up] and
                    [e['ev'] for e in pipe_events(old[1])] == ['up','down'], 'unstable or duplicate up')
            note('new-generation', state=st, status=json.loads(status.read_text()), health=health)
        else:
            require(got.returncode in (7, 28, 52, 56) and code == '000' and not data and
                    'GET ' not in Path('origin.log').read_text() and still_down() and
                    'client connected' not in Path('spare.log').read_text(), 'denied spare carried traffic or revived')
            note('denied', state=helper_state(), pid=old[0], health=pipe_events(old[1]))
        require(auth.count >= 2 and auth.error is None and srv.poll() is None and origin.poll() is None,
                'fixture failed or did not complete two spare auth verdicts')
        note('PASS', case=mode, events=notices())


try:
    gate()
except Exception:
    for log in sorted(work.glob('*.log')):
        print(f'{log.name}:\n{log.read_text(errors="replace")[-4000:]}', file=sys.stderr)
    raise
# Exit of namespace PID 1 also kills every descendant (including SIGSTOPped peers).
PY
