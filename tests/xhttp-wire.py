"""Clash YAML → реальные HEADERS/DATA без сокетов, TLS и сторонних модулей."""
import io
import subprocess
import sys


# Подмножество HPACK, которое пишет h2.c: статическая таблица и литералы без Huffman.
def headers(payload):
    src = io.BytesIO(payload)

    def integer(b, mask):
        n = b & mask
        if n == mask:
            shift = 0
            while True:
                c = src.read(1)[0]
                n += (c & 127) << shift
                if c < 128:
                    break
                shift += 7
        return n

    def string():
        b = src.read(1)[0]
        assert b < 128
        return src.read(integer(b, 127)).decode('ascii')

    names = {1: ':authority', 4: ':path', 17: 'accept-language', 19: 'accept',
             24: 'cache-control', 31: 'content-type', 51: 'referer', 58: 'user-agent'}
    fields = {}
    while b := src.read(1):
        b = b[0]
        if b & 128:
            key, value = {130: (':method', 'GET'), 131: (':method', 'POST'),
                          135: (':scheme', 'https')}[b]
        else:
            assert b < 16
            k = integer(b, 15)
            key, value = names[k] if k else string(), string()
        assert key not in fields
        fields[key] = value
    return fields


def requests(opts, host='node.example', stream=0, source=None):
    config = '''proxies:
  - name: issue43
    server: node.example
    port: 443
    uuid: 00112233-4455-6677-8899-aabbccddeeff
    type: vless
    network: xhttp
    tls: true
    xhttp-opts:
''' + ''.join('      ' + line + '\n' for line in opts.strip().splitlines())
    if source is not None:
        config = source
    cmd = [sys.argv[1], '--wire']
    if 'sc-max-each-post-bytes' in opts:
        cmd.append('check-post-range')
    data = subprocess.check_output(cmd, input=config.encode())
    result = []
    preface = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
    while data:
        if data.startswith(preface):
            data = data[len(preface):]
        n = int.from_bytes(data[:3], 'big')
        typ, flags = data[3:5]
        sid = int.from_bytes(data[5:9], 'big')
        payload, data = data[9:9+n], data[9+n:]
        assert len(payload) == n
        if typ == 1:
            assert flags & 4 and (not result or result[-1][3])
            result.append([sid, headers(payload), b'', flags & 1])
        elif typ == 0:
            r = result[-1]
            assert sid == r[0] and not r[3]
            r[2] += payload
            r[3] = flags & 1
    if stream:
        assert len(result) == stream and result[-1][2] == b'\0\xfb\xff\0'
        return result
    assert [r[0] for r in result] == [1, 1, 3]
    assert all(r[3] and r[1][':scheme'] == 'https' and r[1][':authority'] == host for r in result)
    return result


session = '00000000-0000-4000-8000-000000000000'
issue = '''path: /sync/stream
mode: packet-up
x-padding-obfs-mode: true
x-padding-method: tokenish
x-padding-placement: query
seq-placement: query
uplink-http-method: POST
sc-max-each-post-bytes: 131072-262144
x-padding-bytes: 1-4'''


def body_profile(opts, paths, refs):
    for i, (_, h, body, _) in enumerate(requests(opts)):
        assert h[':path'] == paths[i], h
        assert h[':method'] == ('POST' if i else 'GET')
        assert h.get('referer') == refs[i]
        assert h.get('content-length') == [None, '3', '1'][i]
        assert not {'x-padding', 'x-data-0', 'x-session', 'content-type', 'transfer-encoding'} & h.keys()
        assert body == [b'', b'\x00\xfb\xff', b'\x00'][i]


# Детерминированная Base62 '0' занимает 5 бит: для целей 1, 2, 3 байта нужны 1, 2, 4 знака.
base = '/sync/stream/' + session
body_profile(issue, [base + q for q in ('?x_padding=0', '?x_padding=00&x_seq=0',
                                       '?x_padding=0000&x_seq=1')], [None]*3)
body_profile(issue + '\nx-padding-key: zPad\nseq-key: Seq',
             [base + q for q in ('?zPad=0', '?Seq=0&zPad=00', '?Seq=1&zPad=0000')], [None]*3)
base = '/exchange/' + session
body_profile('path: /exchange/\nmode: auto\nx-padding-bytes: 100-1000',
             [base, base+'/0', base+'/1'],
             ['https://node.example/exchange/?x_padding=' + 'X'*n for n in (100, 325, 550)])

opts = '''path: /sync/stream
mode: packet-up
session-placement: header
seq-placement: query
uplink-data-placement: header
uplink-http-method: GET
x-padding-obfs-mode: true
x-padding-placement: queryInHeader
x-padding-method: repeat-x
x-padding-bytes: 4'''
for i, (_, h, body, _) in enumerate(requests(opts)):
    assert h[':method'] == 'GET' and h[':path'] == '/sync/stream' + ['', '?x_seq=0', '?x_seq=1'][i]
    assert h['x-session'] == session and h['x-padding'] == 'https://node.example/sync/stream?x_padding=XXXX'
    assert h.get('x-data-0') == [None, 'APv_', 'AA'][i] and not body
    assert not {'referer', 'content-length', 'content-type'} & h.keys()
print('xhttp-wire: GET и два пакета для каждого профиля совпали')

# У Xray параметры запроса следуют за идентификатором сессии и номером POST.
for i, (_, h, _, _) in enumerate(requests('path: "/a b?key=1"\nhost: front.example\nx-padding-bytes: 4', 'front.example')):
    assert h[':path'] == '/a%20b/' + session + ['', '/0', '/1'][i] + '?key=1', h
    assert h['referer'] == 'https://front.example/a%20b/?x_padding=XXXX'
for count, mode in enumerate(('stream-one', 'stream-up'), 1):
    for flag in ('true', 'false'):
        fields = f'mode: {mode}\npath: "/lab?k=1"\nno-grpc-header: {flag}\nx-padding-bytes: 4'
        for _, h, _, _ in requests(fields, stream=count):
            assert h[':path'] == '/lab/' + (session if count == 2 else '') + '?k=1', h
            assert h['referer'] == 'https://node.example/lab/?x_padding=XXXX', h
            assert ('content-type' in h) == (flag == 'false' and h[':method'] == 'POST'), h
link = 'vless://u@h:443?type=xhttp&mode=stream-one&extra=%7B%22noGRPCHeader%22%3A+true%7D'
assert 'content-type' not in requests('', stream=1, source=link)[0][1]
print('xhttp-wire: параметры пути и noGRPCHeader совпали')

body_profile('path: /exchange/\nx-padding-bytes: 0',
             ['/exchange/' + session + suffix for suffix in ('', '/0', '/1')],
             ['https://node.example/exchange/?x_padding=' + 'X'*n for n in (100, 325, 550)])

# Одни и те же заголовки нужны на GET, на первом и на последующих POST.
custom = '''path: /lab
headers:
  X-Lab: ready
  Accept: text/plain'''
for _, h, _, _ in requests(custom):
    assert h.get('x-lab') == 'ready' and h['accept'] == 'text/plain', h
    assert 'Chrome/' in h['user-agent']
for count, mode in enumerate(('stream-one', 'stream-up'), 1):
    for _, h, _, _ in requests(custom + f'\nmode: {mode}\nno-grpc-header: true', stream=count):
        assert h.get('x-lab') == 'ready' and 'content-type' not in h, h
link = ('vless://u@h:443?extra=%7B%22headers%22%3A%7B%22User-Agent%22%3A%22lab%2F1%22%2C'
        '%22X-Id%22%3A%22a%3Ab%22%7D%7D&type=xhttp&mode=stream-one')
h = requests('', stream=1, source=link)[0][1]
assert h.get('user-agent') == 'lab/1' and h.get('x-id') == 'a:b', h
assert 'sec-ch-ua' not in h and h.get('content-type') == 'application/grpc'
print('xhttp-wire: дополнительные заголовки переданы без дублей')

# Обычное размещение сессии и номера в пути не зависит от места набивки.
padded = 'path: /pad\nx-padding-obfs-mode: true\nx-padding-bytes: 4'
for place, key, value in [('', 'x-padding', 'https://node.example/pad/?x_padding=XXXX'),
                          ('header', 'x-cdn', 'XXXX'), ('cookie', 'cookie', 'pad=XXXX'),
                          ('queryInHeader', 'x-cdn', 'https://node.example/pad/?pad=XXXX'),
                          ('query', '', '?pad=XXXX')]:
    profile = padded
    if place:
        profile += f'\nx-padding-placement: {place}\nx-padding-key: pad\nx-padding-header: X-CDN'
    for mode, count in [('packet-up', 0), ('stream-one', 1), ('stream-up', 2)]:
        for i, (_, h, _, _) in enumerate(requests(profile + f'\nmode: {mode}', stream=count)):
            expected = '/pad/' + ('' if count == 1 else session)
            if not count and i:
                expected += '/' + str(i - 1)
            assert 'referer' not in h and h[':path'] == expected + ('' if key else value), h
            if key:
                assert h.get(key) == value, h
h = requests(padded + '\nx-padding-method: tokenish\nmode: stream-one\nno-grpc-header: true',
             stream=1)[0][1]
assert h['x-padding'].endswith('?x_padding=00000') and 'content-type' not in h, h
print('xhttp-wire: все размещения набивки с сессией в пути совпали')
for _, h, _, _ in requests(padded + '\nx-padding-placement: cookie\nheaders: {Cookie: "a=1"}'):
    assert h.get('cookie') == 'x_padding=XXXX; a=1', h

# Дополнительные заголовки не должны вытеснять ни данные, ни номер POST.
for profile in (opts, issue):
    for i, (_, h, payload, _) in enumerate(requests(profile + '\nheaders: {X-Token: yes, User-Agent: lab}')):
        assert h['x-token'] == 'yes' and h['user-agent'] == 'lab'
        if i and profile == opts:
            assert h['x-data-0'] == ['APv_', 'AA'][i-1]
        if i and profile == issue:
            assert payload and 'x_seq=' in h[':path']
