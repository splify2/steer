"""End-to-end migration on the private ext4 guest. No NIC or external DNS."""
from contextlib import contextmanager
import json
import ssl
import http.client
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import time

import bundle
import pair_gateway
from lan_profile import encode, engine_env, sha
from pair_guest import PACKAGE, RELEASE, PORT, put, router, run
from socks_loopback_test import connect, greeting, request, response

WORK = Path('/disk/complex')
PREFIX = WORK/'prefix'
ORIGINAL = WORK/'original.json'
READY = WORK/'prepared'
SPEC = {
    'version': 2, 'lan': {'devices': ['br-lan']},
    'clients': {'tv': {'addr': ['192.0.2.2', '2001:db8:1::2']},
                'phone': {'addr': ['192.0.2.3', '2001:db8:1::3']}},
    'lists': {'work': {'prefixes_file': 'lists/custom/work.lst', 'proto': 'tcp', 'ports': [17888]},
              'real': {'domains_file': 'lists/custom/real.dom'},
              'fake': {'domains_file': 'lists/custom/fake.dom'}},
    'outputs': {'wan': {'kind': 'interface', 'device': 'wan0', 'ipv6': 'off'},
                'spare': {'kind': 'interface', 'device': 'wan1'},
                'pair': {'kind': 'group', 'members': ['spare', 'wan'], 'pick': 'manual', 'default': 'spare'},
                'allow': {'kind': 'direct'}, 'stop': {'kind': 'block'}},
    'dns': {'mode': 'fakeip', 'upstreams': {'local': {'url': 'udp://198.51.100.2:15353'}},
            'upstream': 'local', 'other': 'local'},
    'rules': [{'name': 'off', 'to': 'all', 'out': 'stop', 'enabled': False},
              {'name': 'deny', 'for': 'tv', 'to': 'work', 'family': 4, 'out': 'stop'},
              {'name': 'deny6', 'for': 'phone', 'to': 'work', 'family': 6, 'out': 'stop'},
              {'name': 'permit', 'to': 'work', 'family': 4, 'out': 'pair'},
              {'name': 'real', 'to': 'real', 'out': 'allow', 'resolve': 'realip'},
              {'name': 'fake', 'to': 'fake', 'out': 'allow'},
              {'name': 'last', 'to': 'all', 'out': 'allow'}]}


def sink():
    listeners = []
    for port in (17888, 17889):
        for family in (socket.AF_INET, socket.AF_INET6):
            s = socket.socket(family, socket.SOCK_STREAM)
            if family == socket.AF_INET6:
                s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            s.bind(('', port))
            s.listen()
            listeners.append(s)
    dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns.bind(('198.51.100.2', 15353))
    dot = socket.socket()
    dot.bind(('198.51.100.2', 1853))
    dot.listen()
    doh = socket.socket()
    doh.bind(('198.51.100.2', 18443))
    doh.listen()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain('/dot.crt','/dot.key')
    context.set_alpn_protocols(['http/1.1'])
    print('ready', flush=True)
    while True:
        for s in select.select([dns, dot, doh, *listeners], [], [])[0]:
            if s in (dot, doh):
                raw,_ = s.accept()
                raw.settimeout(4)
                with raw, context.wrap_socket(raw, server_side=True) as conn, conn.makefile('rb') as stream:
                    if s is doh:
                        assert conn.selected_alpn_protocol() == 'http/1.1'
                        assert stream.readline(1024) == b'POST /dns-query HTTP/1.1\r\n'
                        headers = http.client.parse_headers(stream)
                        assert headers['Content-Type'] == 'application/dns-message'
                        q = stream.read(int(headers['Content-Length']))
                    else:
                        q = stream.read(int.from_bytes(stream.read(2), 'big'))
                    end = q.index(b'\0', 12) + 5
                    answer = (q[:2] + bytes.fromhex('81800001000100000000') + q[12:end] +
                              bytes.fromhex('c00c000100010000003c0004') + socket.inet_aton(
                                  '198.51.100.5' if s is doh else '198.51.100.4'))
                    if s is doh:
                        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n'
                                     b'Connection: close\r\nContent-Length: %d\r\n\r\n' % len(answer) + answer)
                    else:
                        conn.sendall(len(answer).to_bytes(2,'big') + answer)
            elif s is dns:
                q, client = s.recvfrom(2048)
                end = q.index(b'\0', 12) + 5
                answer = (q[:2] + bytes.fromhex('81800001000100000000') + q[12:end] +
                          bytes.fromhex('c00c000100010000003c0004') + socket.inet_aton('198.51.100.3'))
                s.sendto(answer, client)
            else:
                conn, _ = s.accept()
                with conn:
                    conn.sendall(b'alive')


def probe(active):
    def exchange(src, dest, port=17888):
        try:
            with socket.create_connection((dest, port), timeout=1, source_address=(src, 0)) as conn:
                return conn.recv(5) == b'alive'
        except OSError:
            return False

    a, b = '192.0.2.2', '192.0.2.3'
    x, y = '198.51.100.2', '198.51.100.3'
    results = [exchange(a, x), exchange(b, x), exchange(a, y), exchange(a, x, 17889)]
    assert results == [not active or active == 'edited', True, True, True], results
    a6, b6, x6 = '2001:db8:1::2', '2001:db8:1::3', '2001:db8:2::2'
    results = [exchange(a6, x6), exchange(b6, x6), exchange(b6, x6, 17889)]
    assert results == [True, not active, True], results
    if not active:
        return
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        dns.settimeout(4)
        def resolve(label):
            q = bytes.fromhex('45670100000100000000000004') + label + b'\x04test\0\0\1\0\1'
            dns.sendto(q, ('192.0.2.1', 53))
            reply = dns.recv(2048)
            assert reply[:2] == q[:2] and reply[3] & 15 == 0 and reply[6:8] == b'\0\1', reply
            return socket.inet_ntoa(reply[-4:])
        assert resolve(b'real') == y
        if active == 'edited':
            assert resolve(b'dott') == '198.51.100.4'
            assert resolve(b'dohh') == '198.51.100.5'
            print('PASS LAN DoT and DoH over TLS after LAN edit', flush=True)
        fake = resolve(b'fake')
        assert fake.startswith(('198.18.', '198.19.')) and resolve(b'fake') == fake, fake
        assert exchange(a, fake, 17889), fake


def traffic(active):
    run('ip', 'netns', 'exec', 'client', sys.executable, '-BS', __file__, 'edited' if active == 'edited' else 'on' if active else 'off')


def rules():
    return [subprocess.check_output(['ip', family, 'rule', 'show'], timeout=5) for family in ('-4', '-6')]


def clean(initial):
    assert rules() == initial, rules()
    assert b'table inet steer' not in subprocess.check_output(['nft', 'list', 'tables'], timeout=5)
    # A resolver left behind by a killed worker would still own its UDP port.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(('0.0.0.0', 5300))
    traffic(False)


@contextmanager
def process(args, **kwargs):
    with subprocess.Popen(args, stdout=subprocess.PIPE, **kwargs) as child:
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=15)
            except subprocess.TimeoutExpired:
                child.kill()
                raise


def baseline(before, name):
    state = bundle.state_path(PREFIX, before)
    runtime = Path('/run')/name
    runtime.mkdir()
    ctl = runtime/'gateway.sock'
    exe = PREFIX/before/'core'
    env = engine_env(runtime)
    with process([exe, 'daemon', '--watch', '--supervise', '--apply', '--state-dir', runtime,
                  '--socket', ctl, '--spec', state/'spec.json', '--lists-dir', state/'lists'],
                 env=env, cwd=state) as old:
        deadline = time.monotonic() + 16
        while not ctl.is_socket() or b'table inet steer\n' not in subprocess.check_output(['nft','list','tables']):
            if Path('/tmp/steer-ruleset.rejected').exists():
                run('nft', '-c', '-f', '/tmp/steer-ruleset.rejected')
                raise RuntimeError('baseline ruleset rejected')
            assert old.poll() is None and time.monotonic() < deadline
            time.sleep(.1)
        assert pair_gateway.version(ctl)['spec_path'] == str(state/'spec.json')
        traffic(True)
    assert old.returncode == 0
    subprocess.run([exe, 'down', '--state-dir', runtime], env=env, check=True, timeout=10)
    print('PASS 2.7 LAN', name, flush=True)


def edit(url, admin, change):
    host = url.split('/')[2]
    headers = {'Origin': 'http://'+host, 'Content-Type':'application/json',
               'Authorization':'Bearer '+admin.read_text()}

    def call(path, body=None, code=200):
        con = http.client.HTTPConnection(host, timeout=30)
        con.request('GET' if body is None else 'POST','/api/v1/'+path,
                    None if body is None else encode(body).strip(), headers)
        res = con.getresponse()
        data = json.loads(res.read())
        assert res.status == code, (path,res.status,data)
        if path == 'login':
            del headers['Authorization']
            headers.update({'Cookie':res.getheader('Set-Cookie').split(';')[0],
                            'X-Steer-CSRF':res.getheader('X-Steer-CSRF')})
        con.close()
        return data

    call('login', {})
    assert call('capabilities')['lan_routing']
    current = call('lan')
    assert current['revision'] == (1 if change else 2)
    assert 'dns.test' not in str(current)
    if change:
        rules = current['document']['routing']['rules']
        payload = dict(document=current['document'], base_revision=1)
        rules[1]['enabled'] = False
        rules[1]['outbound'] = 'missing'
        call('lan/apply', payload, 422)
        rules[1]['outbound'] = 'stop'
        assert call('lan/validate',payload)['valid']
        assert call('lan')['revision'] == 1
        assert call('lan/apply',payload)['revision'] == 2
        call('lan/apply',payload,409)
    assert call('config')['revision'] == 1
    print('PASS LAN v3 revision, private selectors, independent SOCKS',flush=True)


def migrate():
    SPEC['lists']['secure'] = {'domains_file': 'lists/custom/dot.dom'}
    SPEC['dns']['upstreams']['secure'] = {'url':'tls://dns.test:1853', 'ips':['198.51.100.2']}
    SPEC['rules'].insert(-1, dict(name='dot', to='secure', out='allow', resolve='realip', dns='secure'))
    SPEC['lists']['webdns'] = {'domains_file': 'lists/custom/doh.dom'}
    SPEC['dns']['upstreams']['webdns'] = {'url':'https://dns.test:18443/dns-query', 'ips':['198.51.100.2']}
    SPEC['rules'].insert(-1, dict(name='doh', to='webdns', out='allow', resolve='realip', dns='webdns'))
    PREFIX.mkdir(mode=0o700, parents=True)
    source = WORK/'old'
    data = {'core': Path('/gateway').read_bytes(),
            'state/FORMAT': ('steer-legacy-' + Path('/tag').read_text() + '\n').encode(),
            'state/spec.json': encode(SPEC), 'state/select': b'pair wan\n',
            'state/lists/custom/doh.dom': b'dohh.test\n',
            'state/lists/custom/dot.dom': b'dott.test\n',
            'state/lists/custom/work.lst': b'198.51.100.2/32\n2001:db8:2::2/128\n',
            'state/lists/custom/real.dom': b'real.test\n', 'state/lists/custom/fake.dom': b'fake.test\n'}
    for path, content in data.items():
        dest = source/path
        dest.parent.mkdir(parents=True, exist_ok=True)
        put(dest, content)
    put(ORIGINAL, encode({name:sha(content) for name,content in data.items()}))
    with bundle.locked(PREFIX):
        bundle.install(PREFIX, source, ORIGINAL)
    before = bundle.active(PREFIX)
    initial = rules()
    traffic(False)
    baseline(before, 'before')
    clean(initial)
    common = ['--migrate-policy', '--prefix', PREFIX, '--generation', before, '--manifest', ORIGINAL,
              '--port', str(PORT)]
    pair = [sys.executable, '-BS', '/pair_v27.py', *common]
    receipt = json.loads(subprocess.check_output([*pair, 'plan'], timeout=10))
    assert receipt['capture'] == 'linux-core' and len(receipt['dependencies']) == 5
    inputs = ['--package-manifest', RELEASE, '--expected', receipt['expected']]
    trust = ['--public-key', '/public', '--signature', '/signature']
    run(*pair, 'prepare', '--package', PACKAGE, *inputs, '--out', READY)
    run(*pair, 'activate-checked', *inputs, *trust, '--out', READY)
    selected = bundle.active(PREFIX)
    assert selected != before and not (PREFIX/selected/'legacy-gateway-v2').exists()
    admin = WORK/'admin'
    put(admin, os.urandom(32).hex().encode())
    command = [sys.executable, '-BS', '/pair_service.py', *common, *inputs, *trust, '--candidate', selected,
               '--prepared', READY, '--admin-file', admin]
    command.append('--edit-lan')
    for stop in ('supervisor', 'ui', 'core', 'gateway', 'all', 'normal'):
        with process(command) as proc:
            assert select.select([proc.stdout], [], [], 30)[0]
            info = json.loads(proc.stdout.readline())
            assert info['generation'] == selected and info['revision'] == 1
            assert info['core'] != info['gateway']
            for name in ('core','gateway'):
                assert Path(f"/proc/{info[name]}/exe").samefile(PREFIX/selected/'core')
            traffic('edited' if stop == 'normal' else True)
            if stop in ('all','normal'):
                edit(info['url'], admin, stop == 'all')
                traffic('edited')
            with connect(PORT) as sock:
                greeting(sock)
                sock.sendall(request(17888))
                assert response(sock) == 2
            if stop in ('ui', 'core', 'gateway'):
                os.kill(info[stop], signal.SIGKILL)
                assert proc.wait(timeout=20) == 1
            elif stop == 'all':
                os.kill(proc.pid, signal.SIGSTOP)
                for name in ('gateway', 'ui', 'core'):
                    os.kill(info[name], signal.SIGKILL)
                proc.kill()
                assert proc.wait(timeout=5) == -signal.SIGKILL
                assert (bundle.state_path(PREFIX, selected)/'lan-owner.json').exists()
                assert b'table inet steer' in subprocess.check_output(['nft','list','tables'])
                continue
            elif stop == 'supervisor':
                proc.kill()
                assert proc.wait(timeout=5) == -signal.SIGKILL
                # The isolated LAN worker inherits the lock through cmd_down.
                deadline = time.monotonic() + 15
                while True:
                    try:
                        with bundle.locked(PREFIX):
                            break
                    except BlockingIOError:
                        assert time.monotonic() < deadline
                        time.sleep(.1)
        assert proc.returncode == {'normal': 0, 'supervisor': -signal.SIGKILL}.get(stop, 1)
        clean(initial)
        print('PASS migrated Core LAN, client, list, group, DNS, SOCKS and stop', stop, flush=True)
    run(*pair, 'rollback', '--candidate', selected, '--candidate-manifest', READY/'manifest.json')
    assert bundle.active(PREFIX) == before
    for name, content in data.items():
        if name.startswith('state/'):
            assert bundle.read_file(bundle.state_path(PREFIX, before), name[6:]) == content
    baseline(before, 'rollback')
    clean(initial)


def exercise():
    router(True)
    # Terminate the Linux watcher's fixed ICMP checks inside the sink. With
    # a silent WAN its first verdict would race the manual-group assertion.
    run('ip', '-n', 'sink', 'link', 'set', 'lo', 'up')
    for addr in ('1.1.1.1/32', '8.8.8.8/32'):
        run('ip', '-n', 'sink', 'addr', 'add', addr, 'dev', 'lo')
    run('ip', 'route', 'add', 'default', 'via', '198.51.100.2', 'dev', 'wan0')
    for ns, address in [('client','192.0.2.3'), ('sink','198.51.100.3')]:
        run('ip', '-n', ns, 'addr', 'add', address+'/24', 'dev', 'eth0')
    for ns, dev, prefix in [('client','br-lan','2001:db8:1::'), ('sink','wan0','2001:db8:2::')]:
        run('ip', '-6', 'addr', 'add', prefix+'1/64', 'dev', dev, 'nodad')
        run('ip', '-n', ns, '-6', 'addr', 'add', prefix+'2/64', 'dev', 'eth0', 'nodad')
        run('ip', '-n', ns, '-6', 'route', 'add', 'default', 'via', prefix+'1')
    run('ip', '-n', 'client', '-6', 'addr', 'add', '2001:db8:1::3/64', 'dev', 'eth0', 'nodad')
    Path('/proc/sys/net/ipv6/conf/all/forwarding').write_text('1')
    with process(['ip', 'netns', 'exec', 'sink', sys.executable, '-BS', __file__, 'sink']) as server:
        assert server.stdout.readline() == b'ready\n'
        migrate()


if __name__ == '__main__':
    assert Path('/.pair-vm').exists()
    if sys.argv[1] == 'sink':
        sink()
    else:
        probe('edited' if sys.argv[1] == 'edited' else sys.argv[1] == 'on')
