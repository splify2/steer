"""Ответчики и генераторы. Запускаются драйвером внутри LAN/интернета, без внешнего I/O."""
import asyncio
import hashlib
import importlib.util
import ipaddress
import json
import os
import socket
import struct
import sys
import time
from pathlib import Path

HOSTS = ('203.0.113.7', '2001:db8:99::7')
TARGETS = ('1.1.1.1', '8.8.8.8')


def require(ok, data):
    if not ok:
        raise RuntimeError(data)


def record(file, **data):
    with Path(file).open('a') as f:
        f.write(json.dumps(data) + '\n')


def emit(data):
    print(json.dumps(data), flush=True)


def corpus():
    spec = importlib.util.spec_from_file_location('reference', Path(__file__).with_name('torrent-samples.py'))
    if not Path(spec.origin).exists():
        spec = importlib.util.spec_from_file_location('reference', Path(__file__).parents[1]/'torrent-samples.py')
    ref = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ref)
    rows = {name: (proto, [pl], port, ref.verdicts(name, proto, pl, port)[2])
            for name, proto, pl, port in ref.SAMPLES}
    # Синтаксически полный TLS 1.2 ClientHello с SNI и фиксированным random.
    host = b'bench.test'
    sni = struct.pack('!HBH', len(host)+3, 0, len(host)) + host
    ext = struct.pack('!HH', 0, len(sni)) + sni
    hello = bytes.fromhex('0303') + bytes(range(32)) + bytes.fromhex('000004c02fcca80100')
    hello += struct.pack('!H', len(ext)) + ext
    handshake = b'\x01' + len(hello).to_bytes(3, 'big') + hello
    record_tls = bytes.fromhex('160301') + struct.pack('!H', len(handshake)) + handshake
    # MSE: initial message public DH value (96 B) + deterministic padding; no cleartext magic.
    prime = int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08'
                '8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B'
                '302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A63A36210000000000090563', 16)
    mse = pow(2, 0x2304650123456789, prime).to_bytes(96, 'big') + b'\x1c'*17
    rows.update({
        'bt-split': ('tcp', [ref.BT_HS[:9], ref.BT_HS[9:]], None, True),
        'mse-first': ('tcp', [mse], None, True),
        'https-clienthello': ('tcp', [record_tls], 443, False),
        'game-udp': ('udp', [b'\xff\xff\xff\xffTSource Engine Query\0'], None, False),
        'rtp-voip': ('udp', [bytes.fromhex('806000010203040512345678') + b'\xd5'*160], None, False),
    })
    return rows


def role(ip):
    return {'10.30.0.1': 'primary', '10.31.0.1': 'spare', 'fd00:30::1': 'primary',
            'fd00:31::1': 'spare'}.get(ip, 'wan')


async def stream_reply(reader, writer, tag=None):
    try:
        while data := await reader.read(65536):
            writer.write(tag if tag else data)
            await writer.drain()
    except (OSError, asyncio.CancelledError):
        pass
    finally:
        writer.close()


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, mode, value):
        self.mode, self.value, self.seen = mode, value, set()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if self.mode == 'echo':
            self.transport.sendto(self.value, addr)
        elif self.mode == 'pps':
            if data == b'warmup':
                self.transport.sendto(b'ready', addr)
            elif len(data) == 64 and data[:4] == b'P230':
                self.seen.add(struct.unpack_from('!I', data, 4)[0])
            elif data == b'report':
                self.transport.sendto(str(len(self.seen)).encode(), addr)
        elif self.mode == 'dns-forward':
            asyncio.create_task(self.forward(data, addr))
        else:
            if len(data) < 17:
                return
            end = data.find(b'\0', 12)
            if end < 0 or len(data) < end+5:
                return
            labels = []
            raw = data[12:end]
            while raw:
                n = raw[0]
                if not 0 < n <= 63 or len(raw) < n+1:
                    return
                labels.append(raw[1:n+1].decode('ascii', 'replace').lower())
                raw = raw[n+1:]
            name = '.'.join(labels)
            typ, klass = struct.unpack_from('!HH', data, end+1)
            good = (name == 'bench.test' or name.endswith('.bench.test')) and typ in (1, 28) and klass == 1
            record(self.value, name=name, qtype=typ, src=addr[0])
            reply = data[:2] + struct.pack('!HHHHH', 0x8180 if good else 0x8183, 1, int(good), 0, 0) + data[12:end+5]
            if good:
                ip = ipaddress.ip_address(HOSTS[typ == 28]).packed
                reply += struct.pack('!HHHIH', 0xc00c, typ, klass, 90, len(ip)) + ip
            self.transport.sendto(reply, addr)


    async def forward(self, data, addr):
        loop = asyncio.get_running_loop()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.connect((self.value, 53))
            try:
                await loop.sock_sendall(sock, data)
                self.transport.sendto(await asyncio.wait_for(loop.sock_recv(sock, 4096), 1), addr)
            except (OSError, TimeoutError):
                pass


async def service(mode, address, ports, value, ready):
    loop = asyncio.get_running_loop()
    tag = value.encode()

    async def http(reader, writer):
        peer = role(writer.get_extra_info('peername')[0])
        addr = writer.get_extra_info('sockname')[0]
        try:
            header = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 4)
            method, uri, _ = header.split(b'\r\n', 1)[0].decode().split()
            if method != 'GET':
                return
            if addr in TARGETS:
                fault = json.loads(Path(value).read_text())
                action = fault.get(addr, 'ok') if peer == 'primary' else 'ok'
                received = time.monotonic()
                record(value+'.hits', at=received, target=addr, peer=peer, action=action, uri=uri)
                if action != 'ok':
                    await asyncio.sleep(float(action))
            if uri == '/bulk':
                # Детерминированное тело; не читать диск в измерении CPU/MiB.
                size = int(os.environ['PERF_BULK_BYTES'])
                payload = b'Z'*65536
            else:
                payload = (peer+'\n').encode()
                size = len(payload)
            writer.write(f'HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {size}\r\n\r\n'.encode())
            if addr in TARGETS:
                await writer.drain()
                record(value+'.answers', at=time.monotonic(), target=addr, peer=peer, action=action, uri=uri,
                       first_byte_s=time.monotonic()-received)
            left = size
            while left:
                b = payload[:left]
                writer.write(b)
                await writer.drain()
                left -= len(b)
        except (OSError, ValueError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()

    transports, servers = [], []
    for port in map(int, ports.split(',')):
        if mode in ('dns', 'dns-forward', 'pps', 'echo'):
            t, _ = await loop.create_datagram_endpoint(lambda: Datagram(mode, tag if mode == 'echo' else value),
                                                       local_addr=(address, port))
            if mode == 'pps':
                t.get_extra_info('socket').setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024**2)
            transports.append(t)
        if mode in ('echo', 'stream', 'http'):
            handler = http if mode == 'http' else (
                lambda r, w: stream_reply(r, w, tag if mode == 'echo' else None))
            servers.append(await asyncio.start_server(handler, address, port, backlog=4096,
                                                      reuse_address=True))
    Path(ready).touch()
    try:
        await asyncio.Future()
    finally:
        for t in transports:
            t.close()
        for s in servers:
            s.close()


def connect(dst, port, timeout=1, source=None):
    return socket.create_connection((dst, port), timeout, source_address=source)


def udp(dst, sport=0):
    sock = socket.socket(socket.AF_INET6 if ':' in dst else socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('::' if ':' in dst else '0.0.0.0', sport))
    return sock


def packet(dst, port, sport, name, repeat, sync=None, go=None):
    proto, parts, _, _ = corpus()[name]
    if repeat and port != 53:
        parts = [b'opaque-after-sample']
    replies, errors = [], []
    try:
        if proto == 'tcp':
            with connect(dst, port, .75, ('::' if ':' in dst else '0.0.0.0', sport)) as sock:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if sync:
                    Path(sync).touch()
                    limit = time.monotonic()+10
                    while not Path(go).exists():
                        require(time.monotonic() < limit, 'нет разрешения на первый payload')
                        time.sleep(.01)
                else:
                    time.sleep(.075)  # SYN/ACK до payload; для split не склеиваем записи.
                for part in parts:
                    sock.sendall(part)
                    try:
                        b = sock.recv(256)
                        if b:
                            replies.append(b.decode())
                        else:
                            break
                    except TimeoutError:
                        errors.append('timeout')
        else:
            with udp(dst, sport) as sock:
                sock.connect((dst, port))
                sock.settimeout(.75)
                sock.send(parts[0])
                data = sock.recv(256)
                if port == 53:
                    require(len(data) >= 12 and data[:2] == parts[0][:2] and data[2] & 128, 'wrong DNS reply')
                    replies.append('dns')
                else:
                    replies.append(data.decode())
    except OSError as e:
        errors.append(type(e).__name__)
    emit(dict(replies=replies, errors=errors, source_port=sport, destination_port=port))


def udp_load(dst, port, seconds, pps, sync, go):
    with udp(dst) as s:
        s.connect((dst, port))
        # Одна 5-tuple с начала roundtrip до конца измерения. Пока родитель снимает
        # conntrack, посылать только прогрев: ACK успевает сделать запись двусторонней.
        deadline = time.monotonic() + 15
        ready = Path(sync)
        while not Path(go).exists():
            require(time.monotonic() < deadline,
                    'не открыт затвор UDP' if ready.exists() else 'warmup UDP not confirmed')
            s.send(b'warmup')
            s.settimeout(.2)
            try:
                require(s.recv(64) == b'ready', 'wrong UDP responder')
            except TimeoutError:
                continue
            if not ready.exists():
                tmp = ready.with_suffix('.tmp')
                tmp.write_text(str(s.getsockname()[1]))
                tmp.replace(ready)
            time.sleep(.025)
        start = time.monotonic()
        n = missed = 0
        s.setblocking(False)
        while (now := time.monotonic()) < start+seconds:
            due = min(int((now-start)*pps)+1, n+128)
            for _ in range(n, due):
                try:
                    s.send(struct.pack('!4sI56x', b'P230', n+missed))
                    n += 1
                except BlockingIOError:
                    missed += 1
            if due <= n:
                time.sleep(max(0, min(.001, start+(n/pps)-time.monotonic())))
        elapsed = time.monotonic()-start
        time.sleep(.25)  # дать уже отправленным пакетам дойти до счётчика приёмника
        s.send(b'report')
        deadline = time.monotonic() + 2
        while True:
            left = deadline - time.monotonic()
            require(left > 0, 'нет UDP-отчёта получателя')
            s.settimeout(left)
            data = s.recv(64)
            if data != b'ready':  # Поздний ответ прогрева вне измерения.
                received = int(data)
                break
        require(0 < received <= n and n > 0, (n, received))
        emit(dict(sent=n, received=received, sender_eagain=missed, seconds=elapsed,
                  received_pps=received/elapsed, loss_pct=100*(n-received)/n))


def p2p_load(dst, port, count, seconds, sync, go):
    proto, parts, _, _ = corpus()['utp-syn']
    sockets = []
    try:
        for i in range(count):
            s = udp(dst, 40000+i)
            sockets.append(s)
            s.sendto(parts[0], (dst, port))
        Path(sync).touch()
        while not Path(go).exists():
            time.sleep(.01)
        start = time.monotonic()
        rounds = sent = 0
        while time.monotonic()-start < seconds:
            for s in sockets:
                s.sendto(b'opaque-under-churn', (dst, port))
                sent += 1
            rounds += 1
        emit(dict(flows=len(sockets), rounds=rounds, sent=sent, seconds=time.monotonic()-start))
    finally:
        for s in sockets:
            s.close()


def get(dst, port, path, timeout, expect=None):
    import http.client
    c = http.client.HTTPConnection(dst, port, timeout=timeout)
    try:
        c.request('GET', path)
        r = c.getresponse()
        require(r.status == 200 and r.length is not None, (r.status, r.length))
        if expect is None:
            return r.read(32).decode().strip()
        n = 0
        while data := r.read(65536):
            require(data == b'Z'*len(data), 'bulk: повреждение тела')
            n += len(data)
        require(n == expect, (n, expect))
        return n
    finally:
        c.close()


def session(dst, count, sync, close, verify):
    sockets = []
    try:
        for _ in range(count):
            s = connect(dst, 9100, 4)
            sockets.append(s)
            s.sendall(b'x')
            require(s.recv(1) == b'x', 'тихая сессия не открылась сквозь туннель')
        Path(sync).touch()
        # Родитель ограничивает подготовку, закрытие и весь процесс ячейки.
        # Не обрывать законный --idle/--bulk-mib посреди замера.
        while not Path(close).exists():
            if Path(verify).exists():
                for s in sockets:
                    s.sendall(b'y')
                    require(s.recv(1) == b'y', 'тихая сессия потерялась')
                Path(str(verify)+'.done').touch()
                break
            time.sleep(.02)
    finally:
        for s in sockets:
            s.close()
    emit(dict(sessions=count))


async def heartbeat(dst, events, stop):
    reader, writer = await asyncio.wait_for(asyncio.open_connection(dst, 9100), 3)
    i = 0
    try:
        while not Path(stop).exists():
            token = bytes([i % 256])
            writer.write(token)
            await writer.drain()
            require(await asyncio.wait_for(reader.readexactly(1), .8) == token, 'wrong heartbeat')
            record(events, at=time.monotonic(), seq=i, status='ok')
            i += 1
            await asyncio.sleep(.2)
    except (OSError, asyncio.IncompleteReadError, TimeoutError) as e:
        record(events, at=time.monotonic(), seq=i, status=type(e).__name__)
    finally:
        writer.close()


def dial(dst, port, ready, stop):
    with connect(dst, port) as s:
        s.sendall(b'X')
        require(s.recv(1) == b'X', 'background route did not echo')
        Path(ready).touch()
        deadline = time.monotonic()+10
        while not Path(stop).exists() and time.monotonic() < deadline:
            s.sendall(b'X')
            require(s.recv(1) == b'X', 'background route stopped echoing')
            time.sleep(.04)


def samples(dst, events, stop):
    while not Path(stop).exists():
        start = time.monotonic()
        try:
            result = get(dst, 8080, '/get', .4)
        except (OSError, TimeoutError, ValueError, RuntimeError) as e:
            result = type(e).__name__
        record(events, start=start, at=time.monotonic(), result=result)
        time.sleep(max(0, .15-(time.monotonic()-start)))


def main(argv):
    mode, *a = argv
    if mode in ('http', 'dns', 'dns-forward', 'stream', 'echo', 'pps'):
        asyncio.run(service(mode, *a))
    elif mode == 'packet':
        packet(a[0], int(a[1]), int(a[2]), a[3], int(a[4]), *a[5:])
    elif mode == 'udp-load':
        udp_load(a[0], int(a[1]), float(a[2]), int(a[3]), *a[4:])
    elif mode == 'p2p-load':
        p2p_load(a[0], int(a[1]), int(a[2]), float(a[3]), *a[4:])
    elif mode == 'sessions':
        session(a[0], int(a[1]), *a[2:])
    elif mode == 'heartbeat':
        asyncio.run(heartbeat(*a))
    elif mode == 'dial':
        dial(a[0], int(a[1]), *a[2:])
    elif mode == 'gets':
        samples(*a)
    elif mode == 'get':
        emit({'result': get(a[0], int(a[1]), a[2], float(a[3]), int(a[4]) if len(a) > 4 else None)})
    elif mode == 'cpu':
        while True:
            hashlib.sha256(b'fixture'*128).digest()
    else:
        raise ValueError(mode)


if __name__ == '__main__':
    main(sys.argv[1:])
