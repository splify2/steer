"""Живые локальные соединения XHTTP. Часы и дескрипторы настоящие."""
import contextlib
import json
import os
import tempfile
import select
import socket
import struct
import subprocess
import sys
import time
import traceback
from xhttp_headers import headers


def listener():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen()
    sock.settimeout(2)
    return sock


def frame(kind, stream, payload=b"", flags=0):
    return struct.pack("!IBI", (len(payload) << 8) | kind, flags, stream) + payload


def read(sock, count):
    data = b""
    while len(data) < count:
        part = sock.recv(count - len(data))
        assert part, "преждевременный конец связи"
        data += part
    return data


def read_frame(sock):
    tag, flags, sid = struct.unpack("!IBI", read(sock, 9))
    return tag & 255, sid, flags, read(sock, tag >> 8)


def take(sock, kind, stream):
    actual, sid, flags, data = read_frame(sock)
    assert (actual, sid) == (kind, stream), (actual, sid, kind, stream)
    return flags, data


def request(sock, sid):
    flags, data = take(sock, 1, sid)
    assert flags & 4
    return headers(data)


def quiet(sock):
    assert not select.select([sock], [], [], .08)[0], "лишняя запись"


class Lab(contextlib.ExitStack):
    def __init__(self, mode="stream-one", split=False, interval=300, defaults=False, **limits):
        super().__init__()
        self.up = self.enter_context(listener())
        self.down = self.enter_context(listener())
        extra = dict(xmux=limits or {"maxConcurrency": 8}, scMinPostsIntervalMs=interval,
                     scMaxEachPostBytes=4)
        if defaults:
            extra = {}
        if split:
            extra["downloadSettings"] = dict(address="down.example", port=self.down.getsockname()[1],
                network="xhttp", security="none", xhttpSettings=dict(path="/get", host="other.example",
                headers={"X-Down": "yes"}, xmux={"maxConcurrency": 8}))
        stream = dict(network="xhttp", security="none",
                      xhttpSettings=dict(mode=mode, path="/up", extra=extra))
        node = dict(protocol="vless", streamSettings=stream, settings=dict(address="example.org",
                    port=443, id="00112233-4455-6677-8899-aabbccddeeff", encryption="none"))
        self.proc = self.enter_context(subprocess.Popen(
            [sys.argv[1], "--mux", str(self.up.getsockname()[1])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True))
        self.proc.stdin.write(json.dumps({"outbounds": [node]}) + "\n")

    def cmd(self, line, expected=0):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        if not select.select([self.proc.stdout], [], [], 4)[0]:
            self.proc.kill()
            raise TimeoutError(line)
        result = self.proc.stdout.readline().strip()
        assert result == str(expected), (line, result, expected)

    def accept(self, down=False):
        sock = self.enter_context((self.down if down else self.up).accept()[0])
        sock.settimeout(2)
        assert read(sock, 24) == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
        take(sock, 4, 0)
        take(sock, 8, 0)
        return sock


def defaults(mode):
    with Lab(mode, defaults=True) as lab:
        pool = []
        for i in range(3):
            lab.cmd(f"o {i}")
            a = lab.accept()
            pool.append(a)
            request(a, 1)
            if mode == "stream-up":
                request(a, 3)
        lab.cmd("o 3")
        (shared,), _, _ = select.select([*pool, lab.up], [], [], 2)
        assert shared in pool, "четвёртый сеанс открыл лишнюю связь"
        sid = 5 if mode == "stream-up" else 3
        path = request(shared, sid)[":path"]
        if mode == "stream-up":
            request(shared, sid + 2)
        lab.cmd("w 3 2")
        if mode == "packet-up":
            post(shared, sid + 2, path + "/0", b"dd")
        else:
            assert take(shared, 0, sid + (2 if mode == "stream-up" else 0))[1] == b"dd"
        shared.sendall(frame(1, sid, b"\x88", 4) + frame(0, sid, b"DD"))
        lab.cmd("r 3 2")
        quiet(lab.up)


def single_use():
    with Lab(cMaxReuseTimes=1) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("c 0")
        take(a, 3, 1)
        lab.cmd("o 1")
        request(lab.accept(), 1)
    with Lab(maxConcurrency=1) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        b = lab.accept()
        request(b, 1)
        lab.cmd("c 0")
        take(a, 3, 1)
        lab.cmd("o 2")
        request(a, 3)


def distribution(**limits):
    with Lab(**limits) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        request(a, 3)
        lab.cmd("o 2")
        b = lab.accept()
        request(b, 1)
        lab.cmd("w 0 7")
        lab.cmd("w 1 4")
        # Команда w пишет в локальную пару сеанса. Если обе пары готовы
        # в одном poll, xmux может отправить DATA потока 3 раньше потока 1.
        uploads = sorted(read_frame(a) for _ in range(2))
        assert uploads == [(0, 1, 0, b"a"*7), (0, 3, 0, b"b"*4)], uploads
        a.sendall(frame(1, 3, b"\x88", 4) + frame(1, 1, b"", 0)[:5])
        a.sendall(frame(1, 1, b"", 0)[5:] + frame(9, 1, b"\x88", 4) +
                  frame(0, 3, b"BBB") + frame(0, 1, b"AA") + frame(0, 3, b"B"))
        lab.cmd("r 0 2")
        lab.cmd("r 1 4")
        a.sendall(frame(3, 1, struct.pack("!I", 8)))
        lab.cmd("e 0", -53)
        lab.cmd("f 1")
        assert take(a, 0, 3) == (1, b"")
        a.sendall(frame(0, 3, flags=1))
        lab.cmd("r 1", -34)


def connections():
    with Lab(maxConnections=2) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        b = lab.accept()
        request(b, 1)
        lab.cmd("o 2")
        (ready,), _, _ = select.select([a, b], [], [], 1)
        request(ready, 3)
        quiet(lab.up)


def windows():
    with Lab() as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        request(a, 3)
        a.sendall(frame(4, 0, struct.pack("!HI", 4, 0)))
        assert take(a, 4, 0) == (1, b"")
        lab.cmd("w 0 1")
        lab.cmd("w 1 1")
        quiet(a)
        a.sendall(frame(8, 3, struct.pack("!I", 1)))
        assert take(a, 0, 3)[1] == b"b"
        quiet(a)
        a.sendall(frame(4, 0, struct.pack("!HI", 4, 65535)))
        take(a, 4, 0)
        assert take(a, 0, 1)[1] == b"a"
        for _ in range(3):
            lab.cmd("w 1 16384")
            assert len(take(a, 0, 3)[1]) == 16384
        lab.cmd("w 1 16382")
        assert len(take(a, 0, 3)[1]) == 16381
        quiet(a)
        a.sendall(frame(8, 0, struct.pack("!I", 1)))
        assert take(a, 0, 3)[1] == b"b"
        a.sendall(frame(1, 1, b"\x88", 4) + frame(0, 1, b"A"*16384)*2)
        assert take(a, 8, 0)[1] == take(a, 8, 1)[1] == struct.pack("!I", 32768)
        lab.cmd("r 0 32768")


def drain():
    with Lab() as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        request(a, 3)
        a.sendall(frame(7, 0, struct.pack("!II", 1, 0)) + frame(1, 1, b"\x88", 4) + frame(0, 1, b"A"))
        lab.cmd("r 0 1")
        lab.cmd("r 1", -53)
        lab.cmd("o 2")
        request(lab.accept(), 1)
        lab.cmd("w 0 1")
        assert take(a, 0, 1)[1] == b"a"


def age():
    with Lab(hMaxReusableSecs=1, hKeepAlivePeriod=1) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        flags, key = take(a, 6, 0)
        assert not flags and len(key) == 8
        a.sendall(frame(6, 0, key, 1))
        lab.cmd("o 1")
        request(lab.accept(), 1)
        lab.cmd("w 0 1")
        assert take(a, 0, 1)[1] == b"a"


def split():
    with Lab("stream-up", True) as lab:
        lab.cmd("o 0")
        a, b = lab.accept(), lab.accept(True)
        up, down = request(a, 1), request(b, 1)
        assert down[":authority"] == "other.example" and down["x-down"] == "yes"
        assert down[":method"] == "GET" and up[":method"] == "POST"
        assert up[":path"].startswith("/up/") and down[":path"] == "/get/" + up[":path"][4:]
        lab.cmd("o 1")
        request(a, 3)
        request(b, 3)
        lab.cmd("w 1 5")
        assert take(a, 0, 3)[1] == b"bbbbb"
        b.sendall(frame(1, 3, b"\x88", 4) + frame(0, 3, b"BBB"))
        lab.cmd("r 1 3")


def low_memory():
    with Lab("stream-up", True) as lab:
        lab.cmd("o 0")
        a, b = lab.accept(), lab.accept(True)
        request(a, 1)
        request(b, 1)
        lab.cmd("m 1")
        request(a, 3)
        request(b, 3)
        lab.cmd("w 1 4")
        assert take(a, 0, 3)[1] == b"bbbb"


def post(a, sid, path, body):
    assert request(a, sid)[":path"] == path
    assert take(a, 0, sid)[1] == body
    assert take(a, 0, sid) == (1, b"")


def interval():
    with Lab("packet-up", interval=450) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        path = request(a, 1)[":path"]
        lab.cmd("o 1")
        other = request(a, 3)[":path"]
        lab.cmd("w 0 8")
        post(a, 5, path + "/0", b"aaaa")
        start = time.monotonic()
        lab.cmd("w 1 2")
        post(a, 7, other + "/0", b"bb")
        assert time.monotonic() - start < .4
        post(a, 9, path + "/1", b"aaaa")
        assert time.monotonic() - start >= .39
        a.sendall(frame(1, 5, b"\x8c", 5))
        lab.cmd("r 0", -52)


def packet_rotate():
    with Lab("packet-up", hMaxRequestTimes=2, interval=10) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        path = request(a, 1)[":path"]
        lab.cmd("w 0 8")
        post(a, 3, path + "/0", b"aaaa")
        b = lab.accept()
        post(b, 1, path + "/1", b"aaaa")
        b.sendall(frame(1, 1, b"\x88", 5) + frame(7, 0, struct.pack("!II", 1, 0)) +
                  frame(6, 0, b"12345678"))
        assert take(b, 6, 0) == (1, b"12345678")
        lab.cmd("w 0 1")
        post(lab.accept(), 1, path + "/2", b"a")


def gather():
    for mode in ("stream-one", "stream-up", "packet-up"):
        with Lab(mode) as lab:
            lab.cmd("o 0")
            lab.cmd("b 0", int(mode == "packet-up"))


def packet_gap():
    with Lab("packet-up", interval=1) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        path = request(a, 1)[":path"]
        lab.cmd("w 0 4")
        post(a, 3, path + "/0", b"aaaa")
        # Сервер принял поток 3, но пока не ответил на первый POST.
        a.sendall(frame(7, 0, struct.pack("!II", 3, 0)) + frame(6, 0, b"12345678"))
        assert take(a, 6, 0) == (1, b"12345678")
        lab.cmd("w 0 64")
        b = lab.accept()
        for seq in range(1, 16):
            sid = 2 * seq - 1
            post(b, sid, f"{path}/{seq}", b"aaaa")
            b.sendall(frame(1, sid, b"\x88", 5))
        # Пока не пришёл ответ с прежней связи, окно по seq заполнено.
        quiet(b)
        a.sendall(frame(1, 3, b"\x88", 5))
        post(b, 31, path + "/16", b"aaaa")


def packet_return():
    with Lab("packet-up", interval=5) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        path = request(a, 1)[":path"]
        # На первой связи пока помещается только GET.
        a.sendall(frame(4, 0, struct.pack("!HI", 3, 1)))
        assert take(a, 4, 0) == (1, b"")
        lab.cmd("w 0 1")
        b = lab.accept()
        post(b, 1, path + "/0", b"a")
        b.sendall(frame(1, 1, b"\x88", 5) + frame(7, 0, struct.pack("!II", 1, 0)) +
                  frame(6, 0, b"12345678"))
        assert take(b, 6, 0) == (1, b"12345678")
        a.sendall(frame(4, 0, struct.pack("!HI", 3, 2)))
        assert take(a, 4, 0) == (1, b"")
        lab.cmd("w 0 1")
        post(a, 3, path + "/1", b"a")
        # Выгрузка вернулась на связь скачивания. Сеанс всё ещё один.
        a.sendall(frame(1, 3, b"\x88", 5) + frame(7, 0, struct.pack("!II", 3, 0)) +
                  frame(1, 1, b"\x88", 5))
        lab.cmd("r 0", -34)
        assert not a.recv(1), "связь осталась занята после GOAWAY и закрытия сеанса"


def finish_full_window():
    with Lab() as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        request(a, 3)
        a.sendall(frame(4, 0, struct.pack("!HI", 4, 0)))
        take(a, 4, 0)
        # В потоке 1 нет данных, в потоке 3 перед FIN ждут два байта.
        lab.cmd("w 1 2")
        lab.cmd("f 1")
        lab.cmd("f 0")
        assert take(a, 0, 1) == (1, b"")
        quiet(a)
        a.sendall(frame(8, 3, struct.pack("!I", 2)))
        assert take(a, 0, 3) == (0, b"bb")
        assert take(a, 0, 3) == (1, b"")


def zero_window():
    with Lab("packet-up", interval=5) as lab:
        lab.cmd("o 0")
        a = lab.accept()
        path = request(a, 1)[":path"]
        a.sendall(frame(4, 0, struct.pack("!HI", 4, 0)))
        assert take(a, 4, 0) == (1, b"")
        lab.cmd("w 0 3")
        assert request(a, 3)[":path"] == path + "/0"
        quiet(a)
        a.sendall(frame(8, 3, struct.pack("!I", 1)) + frame(4, 0, struct.pack("!HI", 4, 8)))
        take(a, 4, 0)
        assert take(a, 0, 3)[1] == b"a"
        assert take(a, 0, 3) == (1, b"")
        post(a, 5, path + "/1", b"aa")


def backpressure():
    with Lab() as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        lab.cmd("o 1")
        request(a, 3)
        a.sendall(frame(1, 1, b"\x88", 4) + frame(1, 3, b"\x88", 4))
        # Перестаём читать первый поток. Общий кредит продолжает поступать.
        block = frame(0, 1, b"A"*16384)*2
        total = 0
        for _ in range(12):
            a.sendall(block)
            total += 32768
            assert take(a, 8, 0)[1] == struct.pack("!I", 32768)
            if not select.select([a], [], [], .12)[0]:
                break
            take(a, 8, 1)
        else:
            raise AssertionError("окно остановленного читателя осталось открытым")
        a.sendall(frame(0, 3, b"B"))
        lab.cmd("r 1 1")
        lab.cmd(f"r 0 {total}")
        assert take(a, 8, 1)[1] == struct.pack("!I", 32768)


def full_window():
    """Окно 4 МиБ, как на устройстве с 512 МБ памяти и больше: сервер вправе прислать его целиком, пока клиент
    не читает. Связь остаётся, данные доходят все (#59)."""
    window = 4 << 20
    with Lab() as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        a.sendall(frame(1, 1, b"\x88", 4))
        a.settimeout(10)
        block = frame(0, 1, b"A" * 16384)
        for _ in range(window // 16384):
            a.sendall(block)
        lab.cmd(f"r 0 {window}")
        # После слива очереди поток получает кредит и продолжается.
        while True:
            kind, sid, _, data = read_frame(a)
            assert kind == 8, (kind, sid, data)
            if sid == 1:
                break
        a.sendall(block)
        lab.cmd("r 0 16384")


def peer_limit():
    with Lab() as lab:
        lab.cmd("o 0")
        a = lab.accept()
        request(a, 1)
        a.sendall(frame(4, 0, struct.pack("!HI", 3, 1)))
        assert take(a, 4, 0) == (1, b"")
        lab.cmd("o 1")
        b = lab.accept()
        request(b, 1)
        lab.cmd("c 0")
        assert take(a, 3, 1)[1] == struct.pack("!I", 8)
        lab.cmd("o 2")
        request(a, 3)
        quiet(lab.up)


def parallel_profile():
    with tempfile.TemporaryDirectory() as path:
        fifo = os.path.join(path, "platform.env")
        os.mkfifo(fifo)
        env = dict(os.environ, STEER_PLUGIN_ETC=path, STEER_PLATFORM="openwrt")
        env.pop("STEER_MARK_FIELD", None)
        subprocess.run([sys.argv[1], "--mark", fifo], check=True, timeout=4, env=env)


tests = {"настройки параллельных установщиков": parallel_profile,
         "без xmux, stream-one": lambda: defaults("stream-one"),
         "без xmux, stream-up": lambda: defaults("stream-up"),
         "без xmux, packet-up": lambda: defaults("packet-up"),
         "один сеанс на связь": single_use,
         "maxConcurrency": lambda: distribution(maxConcurrency=2),
         "cMaxReuseTimes": lambda: distribution(cMaxReuseTimes=2),
         "hMaxRequestTimes": lambda: distribution(hMaxRequestTimes=2),
         "maxConnections": connections, "окна": windows, "GOAWAY": drain,
         "hKeepAlivePeriod и hMaxReusableSecs": age, "downloadSettings": split,
         "повторное открытие без буферов TLS": low_memory,
         "scMinPostsIntervalMs": interval, "смена связи packet-up": packet_rotate,
         "крупные записи packet-up": gather,
         "поздний ответ на POST после GOAWAY": packet_gap,
         "возврат на связь GET": packet_return,
         "конец записи при нулевом окне": finish_full_window,
         "нулевое окно POST": zero_window, "медленный читатель": backpressure,
         "предел потоков сервера и повторное использование": peer_limit}
if sys.argv[2:] == ["--full-window"]:
    tests = {"полное окно 4 МиБ у медленного читателя": full_window}
failed = 0
for name, test in tests.items():
    try:
        test()
        print(name, "ok", flush=True)
    except Exception:
        failed += 1
        print(name, "FAIL", flush=True)
        traceback.print_exc()
print(f"xhttp-mux: {len(tests)-failed} passed, {failed} failed")
sys.exit(bool(failed))
