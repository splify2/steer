"""Два независимых сервера, TCP с отложенным ответом и UDP на loopback."""
import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import threading
import time
from urllib.parse import quote

CLIENT, HY, SB = sys.argv[1:]
IP = "127.0.0.1"
AUTH = "a+b:c@d"
PSK = "one + two"
BAD = "00" * 32


def bound(kind=socket.SOCK_DGRAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind((IP, 0))
    return s


@contextlib.contextmanager
def server(tmp, kind, mask):
    with bound() as udp:
        port = udp.getsockname()[1]
    cert, key = str(tmp / "cert.pem"), str(tmp / "key.pem")
    if kind == "hysteria":
        conf = {"listen": f"{IP}:{port}", "tls": {"cert": cert, "key": key},
                "auth": {"type": "password", "password": AUTH},
                "masquerade": {"type": "string", "string": {"content": "hello"}}}
        if mask:
            fields = {"password": PSK}
            if mask == "gecko":
                fields.update(minPacketSize=600, maxPacketSize=900)
            conf["obfs"] = {"type": mask, mask: fields}
        cmd = [HY, "server", "--disable-update-check"]
    else:
        inbound = {"type": "hysteria2", "listen": IP, "listen_port": port,
                   "users": [{"name": "local", "password": AUTH}],
                   "tls": {"enabled": True, "certificate_path": cert, "key_path": key}}
        if mask:
            inbound["obfs"] = {"type": mask, "password": PSK}
            if mask == "gecko":
                inbound["obfs"].update(min_packet_size=600, max_packet_size=900)
        conf = {"inbounds": [inbound]}
        cmd = [SB, "run"]
    path = tmp / "server.json"
    path.write_text(json.dumps(conf))
    with (tmp / "log").open("w+") as log:
        proc = sp.Popen(cmd + ["-c", str(path)], stdout=log, stderr=log)
        try:
            for _ in range(100):
                time.sleep(.05)
                if proc.poll() is not None:
                    raise RuntimeError(f"{kind} не запустился")
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                    try:
                        probe.bind((IP, port))
                    except OSError as err:
                        if err.errno != errno.EADDRINUSE:
                            raise
                        break
            else:
                raise RuntimeError(f"{kind} не занял порт")
            yield port
        except Exception:
            log.seek(0)
            print(log.read(), file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(3)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()


def respond(listener, mode, delay, received):
    listener.settimeout(13)
    if mode == "udp":
        data, peer = listener.recvfrom(4096)
        received.append(data)
        listener.sendto(data, peer)
        return
    with listener.accept()[0] as s:
        s.settimeout(5)
        data = bytearray()
        while len(data) < 3000:
            chunk = s.recv(3000 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        received.append(data)
        time.sleep(delay)
        try:
            s.sendall(b"B" * 131072)
        except OSError:
            if mode != "fin":
                raise


def exercise(tmp, kind, name, body, mode="tcp", delay=.08):
    sub = tmp / "sub"
    sub.write_text(body)
    env = dict(os.environ, HY2_LOCAL_CA=str(tmp / "cert.pem"),
               STEER_TUN_TCP_HALFCLOSE="1" if mode == "fin" else "0")
    if "lazy=1" in body:
        env["HY2_LOCAL_LAZY"] = "1"
    with bound(socket.SOCK_DGRAM if mode == "udp" else socket.SOCK_STREAM) as listener:
        received = []
        if mode != "deny":
            if mode != "udp":
                listener.listen()
            worker = threading.Thread(target=respond, args=(listener, mode, delay, received), daemon=True)
            worker.start()
        p = sp.run([CLIENT, sub, str(listener.getsockname()[1]), mode], env=env,
                   capture_output=True, text=True, timeout=22)
        print(kind, name, p.stdout.strip(), flush=True)
        # Hysteria 2.14.0 закрывает обе стороны при первом EOF. Допускаем
        # также полный ответ на случай исправления на стороне сервера.
        if p.returncode and (kind != "hysteria" or mode != "fin" or p.returncode != 8):
            raise RuntimeError(f"{kind} {name} код {p.returncode} {p.stderr}")
        if mode == "deny":
            if ("pinSHA256" if "pinSHA256=" in body else "HTTP ") not in p.stdout:
                raise RuntimeError("проба отклонена по другой причине")
        else:
            worker.join(2)
            if worker.is_alive() or received != [b"A" * 3000]:
                raise RuntimeError("цель не получила запрос целиком")


@contextlib.contextmanager
def relay(port):
    # Несколько портов перенаправляются в один сокет сервера, как при DNAT.
    with contextlib.ExitStack() as stack:
        ports = [stack.enter_context(bound()) for _ in range(8)]
        # Для каждого исходного адреса свой сокет. Сервер тоже видит смену порта.
        remotes, routes = {}, {}
        stop = threading.Event()
        seen = []

        def run():
            while not stop.is_set():
                for s in select.select(ports + list(routes), [], [], .1)[0]:
                    if s in routes:
                        local, peer = routes[s]
                        local.sendto(s.recv(65535), peer)
                    else:
                        data, peer = s.recvfrom(65535)
                        if peer not in remotes:
                            remote = stack.enter_context(bound())
                            remote.connect((IP, port))
                            remotes[peer] = remote
                        routes[remotes[peer]] = (s, peer)
                        seen.append((time.monotonic(), ports.index(s)))
                        remotes[peer].send(data)
        worker = threading.Thread(target=run, daemon=True)
        worker.start()
        try:
            yield [s.getsockname()[1] for s in ports]
            if len(remotes) < 3:
                raise RuntimeError(f"за два прыжка использовано сокетов {len(remotes)}")
            if not seen or seen[-1][0] - seen[0][0] < 10:
                raise RuntimeError("нет обмена через диапазон после срока прыжка")
            # Повторный выбор того же порта допустим.
            print("Порты за время обмена", sorted({ports[i].getsockname()[1] for _, i in seen}))
        finally:
            stop.set()
            worker.join()


def check(tmp, kind, pin):
    auth = quote(AUTH, safe="")
    with server(tmp, kind, "") as port:
        url = f"hy2://{auth}@{IP}:{port}/?sni=localhost&obfs=plain"
        exercise(tmp, kind, "TLS", url)
        exercise(tmp, kind, "UDP", url, "udp")
        exercise(tmp, kind, "lazy TCP", url + "&lazy=1&disablePathMTUDiscovery=1&congestion=reno")
        exercise(tmp, kind, "lazy UDP", url + "&lazy=1&disableGSO=true", "udp")
        exercise(tmp, kind, "рост окон", url + "&initStreamReceiveWindow=16384&maxStreamReceiveWindow=65536"
                 "&initConnReceiveWindow=16384&maxConnReceiveWindow=65536", "grow", 0)
        exercise(tmp, kind, "отказ в авторизации", url.replace(auth, "wrong"), "deny")
        exercise(tmp, kind, "отказ по pin", url + f"&insecure=1&pinSHA256={BAD},{BAD}", "deny")
        exercise(tmp, kind, "ротация и fastOpen", url + f"&pinSHA256={BAD},{pin}&fastOpen=true"
                 "&initStreamReceiveWindow=16384&maxStreamReceiveWindow=65536"
                 "&initConnReceiveWindow=32768&maxConnReceiveWindow=131072&up=12&down=20")
        exercise(tmp, kind, "ранний FIN", url, "fin", .25)
        with relay(port) as ports:
            sb = {"type": "hysteria2", "server": IP, "server_port": 1, "password": AUTH,
                  "server_ports": [f"{i}:{i}" for i in ports],
                  "tls": {"enabled": True, "server_name": "localhost", "alpn": ["h3"]},
                  "stream_receive_window": "16 KiB", "connection_receive_window": "32 KiB",
                  "idle_timeout": "4s", "keep_alive_period": "2s", "hop_interval": "5s",
                  "hop_interval_max": "6s", "up_mbps": 12, "down_mbps": 20}
            sb["network"] = "tcp"
            exercise(tmp, kind, "sing-box, простой и прыжки", json.dumps({"outbounds": [sb]}), delay=13.5)
        udp_only = {"type": "hysteria2", "server": IP, "server_port": port, "password": AUTH,
                    "network": ["udp"], "tls": {"enabled": True, "server_name": "localhost"}}
        exercise(tmp, kind, "sing-box только UDP", json.dumps(udp_only), "udp")
    for mask in ("salamander", "gecko"):
        with server(tmp, kind, mask) as port:
            url = f"hysteria2://{auth}@{IP}:1?sni=localhost&mport={port}&obfs={mask}&obfs-password=one+%2B+two"
            if mask == "gecko":
                url += "&minPacketSize=600&maxPacketSize=900"
            exercise(tmp, kind, mask, url + "&insecure=1&alpn=h3&vendor=1")
            yaml = (f"proxies:\n  - type: hysteria2\n    name: test\n    password: '{AUTH}'\n"
                    f"    server: {IP}\n    port: {port}\n    sni: localhost\n    fingerprint: {pin}\n"
                    f"    obfs: {mask}\n    obfs-password: '{PSK}'\n    up: 12 Mbps\n    down: 20 Mbps\n    udp: false\n"
                    "    obfs-min-packet-size: 600\n    obfs-max-packet-size: 900\n")
            exercise(tmp, kind, "Mihomo " + mask, yaml)
            obfs = {"type": mask, "password": PSK}
            if mask == "gecko":
                obfs.update(min_packet_size=600, max_packet_size=900)
            sb = {"type": "hysteria2", "server": IP, "server_port": port, "password": AUTH,
                  "tls": {"enabled": True, "server_name": "localhost"}, "obfs": obfs,
                  "network": ["tcp", "udp"], "vendor": {"ignored": True}}
            exercise(tmp, kind, "JSON sing-box " + mask, json.dumps(sb))
            opts = {"password": PSK}
            if mask == "gecko":
                opts["packetSize"] = "600-900"
            fm = {"udp": [{"type": "salamander", "settings": opts}],
                  "quicParams": {"brutalUp": "12000000", "brutalDown": "20 Mbps",
                                 "udpHop": {"ports": str(port), "interval": "5s"}}}
            exercise(tmp, kind, "fm " + mask, f"hy2://{auth}@{IP}:1?sni=localhost&insecure=t&fm=" + quote(json.dumps(fm)))
            xr = {"protocol": "hysteria", "settings": {"version": 2, "address": IP, "port": 1},
                  "streamSettings": {"hysteriaSettings": {"version": 2, "auth": AUTH},
                                     "tlsSettings": {"serverName": "localhost", "pinnedPeerCertSha256": [BAD, pin]},
                                     "finalmask": fm}}
            exercise(tmp, kind, "Xray " + mask, json.dumps([{"outbounds": [xr]}]))
            # Современная маска отменяет старую настройку прыжков, BBR отменяет brutalUp.
            fm["udp"].append({"type": "udphop", "settings": {"remotePorts": str(port), "interval": "5-10"}})
            fm["quicParams"].update(congestion="bbr", udpHop={"ports": "1"}, initConnectionReceiveWindow=65536,
                                    maxConnectionReceiveWindow=131072, keepAlivePeriod=2, maxIdleTimeout=10)
            exercise(tmp, kind, "udphop и BBR " + mask, json.dumps(xr))


with tempfile.TemporaryDirectory() as work:
    root = Path(work)
    sp.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
            "-nodes", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
            "-keyout", root / "key.pem", "-out", root / "cert.pem"], check=True, stderr=sp.DEVNULL)
    digest = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / "cert.pem").read_text())).hexdigest()
    for binary in ("hysteria", "sing-box"):
        check(root, binary, digest)
