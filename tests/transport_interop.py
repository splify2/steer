#!/usr/bin/env python3
"""Xray/sing-box TLS/REALITY interoperability on disposable loopback endpoints."""
import base64
from urllib.parse import quote_plus
import argparse, json, os, pathlib, selectors, socket, socketserver, ssl, subprocess, tempfile, threading, time
p=argparse.ArgumentParser()
p.add_argument("--xray")
p.add_argument("--xmux", action="store_true", help="два сеанса на общей связи, отдельное скачивание и таймер POST")
p.add_argument("--relay-sing-box", help="пропустить XHTTP к Xray через TCP-входы sing-box")
p.add_argument("--sing-box")
p.add_argument("--oracle")
p.add_argument("--reality-mask", help="Go TLS oracle used as the REALITY handshake target")
p.add_argument("--probe",required=True)
p.add_argument("--subscription",action="store_true",help="проверить полный путь от подписки до эха")
p.add_argument("--xhttp-padding", default="32-48", help="xPaddingBytes с обеих сторон при --subscription")
p.add_argument("--padding-place", choices=("cookie", "query", "header", "queryInHeader"))
p.add_argument("--halfclose",action="store_true")
p.add_argument("--reality",action="store_true",help="Xray REALITY handshake with a local TLS mask")
p.add_argument("--network",choices=("xhttp","tcp","grpc","ws","httpupgrade"),default="xhttp")
a=p.parse_args()
if sum(map(bool,(a.xray,a.sing_box,a.oracle)))!=1:p.error("choose --xray, --sing-box or --oracle")
if a.relay_sing_box and not a.xmux:
    p.error("--relay-sing-box требует --xmux")
if a.xmux:
    if not a.xray or a.network != "xhttp" or a.halfclose:
        p.error("--xmux требует --xray и XHTTP без --halfclose")
    a.subscription = True
upgrade = a.network in ("ws", "httpupgrade")
if upgrade and (a.oracle or a.halfclose or not a.subscription):
    p.error("ws и httpupgrade требуют --subscription и Xray или sing-box без --halfclose")
if a.sing_box and a.network=="xhttp":p.error("у sing-box нет XHTTP")
peer="Xray" if a.xray else "sing-box" if a.sing_box else "Go oracle"
if a.reality and (a.oracle or a.network!="tcp"):p.error("REALITY requires --xray or --sing-box and --network tcp")
if a.reality_mask and not a.reality:p.error("--reality-mask requires --reality")
def read_port(process):
    os.set_blocking(process.stdout.fileno(),False)
    deadline=time.monotonic()+5;data=bytearray()
    with selectors.DefaultSelector() as selector:
        selector.register(process.stdout,selectors.EVENT_READ)
        while b"\n" not in data and len(data)<64:
            remain=deadline-time.monotonic()
            if remain<=0 or not selector.select(remain):raise RuntimeError("oracle startup timeout")
            part=os.read(process.stdout.fileno(),64-len(data))
            if not part:raise RuntimeError("oracle startup EOF")
            data.extend(part)
    fields=bytes(data).strip().split()
    if len(fields)!=2 or fields[0]!=b"PORT":raise RuntimeError("oracle port framing")
    return int(fields[1])
class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        pending=bytearray()
        while True:
            data=self.request.recv(32768)
            if not data:
                if pending:self.request.sendall(pending)
                return
            if a.halfclose:
                pending.extend(data)
                if len(pending)>4096:raise RuntimeError("bounded echo input exceeded")
            else:self.request.sendall(data)
class Server(socketserver.ThreadingTCPServer):
    daemon_threads=True
with tempfile.TemporaryDirectory(prefix="steer-xhttp-interop-") as path,Server(("127.0.0.1",0),Echo) as echo:
    work=pathlib.Path(path)
    threading.Thread(target=echo.serve_forever,daemon=True).start()
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(work/"key.pem"),"-out",str(work/"cert.pem"),"-days","1","-subj","/CN=localhost"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=15)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1",0));port=reserve.getsockname()[1]
    stream={"network":"xhttp","security":"tls","tlsSettings":{"alpn":["h2"],"certificates":[{"certificateFile":str(work/"cert.pem"),"keyFile":str(work/"key.pem")}]},"xhttpSettings":{"path":"/lab","mode":"auto"}}
    if a.network!="xhttp":
        stream.pop("xhttpSettings")
        stream["network"]=a.network
        if a.network=="grpc":stream["grpcSettings"]={"serviceName":"lab"}
        if upgrade:
            stream[a.network + "Settings"] = {"path": "/lab"}
            stream["tlsSettings"]["alpn"] = ["h2", "http/1.1"]
    pad = {}
    if a.padding_place:
        if not (a.subscription and a.network == "xhttp"):
            p.error("--padding-place требует --subscription с XHTTP")
        pad = {"xPaddingObfsMode": True, "xPaddingPlacement": a.padding_place,
               "xPaddingMethod": "tokenish", "xPaddingKey": "lab", "xPaddingHeader": "X-Lab-Pad"}
    if a.subscription:
        if a.oracle:
            p.error("--subscription требует Xray или sing-box")
        if a.network == "tcp":
            stream["tlsSettings"]["alpn"] = ["h2", "http/1.1"]
        elif a.network == "grpc" and a.xray:
            stream["grpcSettings"] = {"serviceName": "lab/1", "multiMode": True}
        elif a.network == "xhttp":
            # Заголовок VLESS и эхо должны пройти несколькими POST у packet-up.
            stream["xhttpSettings"].update(path="/lab?key=1", host="front.example", xPaddingBytes=a.xhttp_padding,
                                           scMaxEachPostBytes=24, **pad)
    mask = None
    mask_process = None
    public_key = None
    if a.reality:
        if a.reality_mask:
            mask_process = subprocess.Popen([a.reality_mask, "raw", str(work/"cert.pem"), str(work/"key.pem")],
                                            stdout=subprocess.PIPE)
            mask_port = read_port(mask_process)
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(work/"cert.pem", work/"key.pem")
            context.set_alpn_protocols(["h2"])
            class Mask(socketserver.BaseRequestHandler):
                def handle(self):
                    try:
                        self.request.settimeout(3)
                        with context.wrap_socket(self.request, server_side=True) as connection:
                            connection.recv(4096)
                    except (OSError, ssl.SSLError):
                        pass
            mask = Server(("127.0.0.1",0), Mask)
            threading.Thread(target=mask.serve_forever, daemon=True).start()
            mask_port = mask.server_address[1]
        keygen = [a.xray,"x25519"] if a.xray else [a.sing_box,"generate","reality-keypair"]
        raw_keys = subprocess.check_output(keygen, text=True)
        keys = dict(line.split(":",1) for line in raw_keys.splitlines() if ":" in line)
        public_key = (keys.get("Password (PublicKey)") or keys.get("Password") or keys.get("PublicKey") or "").strip()
        private_key = keys["PrivateKey"].strip()
        if not public_key:raise RuntimeError("server did not return a public key")
        stream.pop("tlsSettings")
        stream["security"] = "reality"
        stream["realitySettings"] = {"target":"127.0.0.1:"+str(mask_port),
            "serverNames":["localhost"],"privateKey":private_key,"shortIds":["abcd"]}
        if a.xray:
            # Проверяем все три байта версии клиента внутри session_id.
            stream["realitySettings"].update(minClientVer="26.11.9", maxClientVer="26.11.9")
    settings={"clients":[{"id":"00000000-0000-0000-0000-000000000001"}],"decryption":"none"}
    outbound={"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":str(echo.server_address[1])}]}}
    config={"log":{"loglevel":"debug" if os.environ.get("STEER_TEST_DEBUG") else "warning"},"inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"vless","settings":settings,"streamSettings":stream}],"outbounds":[outbound]}
    if a.sing_box:
        tls = {"enabled":True, "certificate_path":str(work/"cert.pem"), "key_path":str(work/"key.pem")}
        if a.subscription and (a.network == "tcp" or upgrade): tls["alpn"] = ["h2", "http/1.1"]
        if a.reality:
            tls = {"enabled":True,"server_name":"localhost","reality":{"enabled":True,
                   "handshake":{"server":"127.0.0.1","server_port":mask_port},
                   "private_key":private_key,"short_id":["abcd"]}}
        inbound = {"type":"vless","listen":"127.0.0.1","listen_port":port,"tls":tls,
                   "users":[{"uuid":settings["clients"][0]["id"]}]}
        if a.network=="grpc":inbound["transport"]={"type":"grpc","service_name":"lab"}
        if upgrade:
            inbound["transport"] = {"type": a.network, "path": "/lab"}
        config={"inbounds":[inbound],"outbounds":[{"type":"direct"}]}
    (work/"config.json").write_text(json.dumps(config))
    with (work/"server.log").open("wb") as log:
        command=[a.xray or a.sing_box,"run","-c",str(work/"config.json")] if not a.oracle else [a.oracle,"raw" if a.network=="tcp" else "http",str(work/"cert.pem"),str(work/"key.pem")]
        server=subprocess.Popen(command,stdout=log if not a.oracle else subprocess.PIPE,stderr=log)
        relay = forward = None
        try:
            if a.oracle:port=read_port(server)
            for attempt in range(100):
                if server.poll() is not None:raise RuntimeError(peer+" startup failed")
                try:
                    with socket.create_connection(("127.0.0.1",port),timeout=.1):break
                except OSError:time.sleep(.02)
            else:raise RuntimeError(peer+" startup timeout")
            modes=("stream-one","stream-up") if a.halfclose else ("stream-one","stream-up","packet-up")
            if a.network!="xhttp":modes=(a.network,)
            if a.xmux:
                # Обоим направлениям нужен один обработчик Xray, с общей таблицей UUID.
                target = port
                if a.relay_sing_box:
                    peer = "sing-box (TCP) → Xray"
                    with socket.socket() as up, socket.socket() as down:
                        up.bind(("127.0.0.1", 0))
                        down.bind(("127.0.0.1", 0))
                        port, down_port = up.getsockname()[1], down.getsockname()[1]
                    conf = {"inbounds": [
                        dict(type="direct", tag=tag, listen="127.0.0.1", listen_port=endpoint,
                             override_address="127.0.0.1", override_port=target)
                        for tag, endpoint in (("up", port), ("down", down_port))],
                        "outbounds": [{"type": "direct"}]}
                    (work/"relay.json").write_text(json.dumps(conf))
                    relay = subprocess.Popen([a.relay_sing_box, "run", "-c", str(work/"relay.json")],
                                             stdout=log, stderr=log)
                    for attempt in range(100):
                        if relay.poll() is not None:
                            raise RuntimeError("sing-box startup failed")
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=.1):
                                break
                        except OSError:
                            time.sleep(.02)
                    else:
                        raise RuntimeError("sing-box startup timeout")
                else:
                    class Forward(socketserver.BaseRequestHandler):
                        def handle(self):
                            with socket.create_connection(("127.0.0.1", target)) as remote:
                                with selectors.DefaultSelector() as sel:
                                    sel.register(self.request, selectors.EVENT_READ, remote)
                                    sel.register(remote, selectors.EVENT_READ, self.request)
                                    while True:
                                        for key, _ in sel.select():
                                            try:
                                                data = key.fileobj.recv(65536)
                                                if not data:
                                                    return
                                                key.data.sendall(data)
                                            except ConnectionError:
                                                return
                    forward = Server(("127.0.0.1", 0), Forward)
                    threading.Thread(target=forward.serve_forever, daemon=True).start()
                    down_port = forward.server_address[1]
            for mode in modes:
                command=[a.probe,str(port),mode,str(echo.server_address[1]),"independent-Xray-echo"]
                if a.halfclose:command.append("halfclose")
                env=dict(os.environ)
                if public_key:env["STEER_TEST_REALITY_KEY"]=public_key
                if a.subscription:
                    user = settings["clients"][0]["id"]
                    if a.sing_box:
                        client_tls = {"enabled": True, "server_name": "localhost", "alpn": ["http/1.1"]}
                        if public_key:
                            client_tls["reality"] = {"enabled": True, "public_key": public_key, "short_id": "abcd"}
                        ob = {"type": "vless", "uuid": user, "server": "test.example", "server_port": port,
                              "tls": client_tls}
                        if a.network == "grpc":
                            client_tls["alpn"] = ["h2"]
                            ob["transport"] = inbound["transport"]
                        if upgrade:
                            client_tls["alpn"] = ["h2", "http/1.1"]
                            ob["transport"] = dict(inbound["transport"], headers={"X-Lab": "ready"})
                    else:
                        client = {"method": a.network, "security": stream["security"]}
                        if public_key:
                            client["realitySettings"] = {"password": public_key, "publicKey": "x"*64, "shortId": "abcd",
                                                         "serverName": "localhost", "fingerprint": "HelloFirefox_148"}
                        else:
                            client["tlsSettings"] = {"serverName": "localhost", "fingerprint": "HelloSafari_26_3",
                                                     "alpn": ["http/1.1" if a.network == "tcp" else "h2"]}
                        if a.network == "grpc":
                            client["grpcSettings"] = dict(stream["grpcSettings"], authority="front.example", user_agent="lab/1")
                        if upgrade:
                            client[a.network + "Settings"] = {"path": "/lab", "headers": {"X-Lab": "ready"}}
                        if a.network == "xhttp":
                            client["xhttpSettings"] = {"mode": mode, "path": "/lab?key=1", "host": "front.example",
                                "extra": {**pad, "xPaddingBytes": a.xhttp_padding, "noGRPCHeader": True,
                                          "headers": {"X-Lab": "ready", "User-Agent": "firefox"}}}
                        ob = {"protocol": "vless", "settings": {"id": user, "address": "test.example", "port": port,
                              "encryption": "none"}, "streamSettings": client}
                        if a.network == "grpc":
                            ob["settings"] = {"vnext": [None, {"address": "test.example", "port": port,
                                              "users": [None, {"id": user, "encryption": "none"}]}]}
                    # Другой протокол до VLESS. Поле address у него имеет свой формат.
                    other = {"protocol": "wireguard", "settings": {"address": ["192.0.2.1/32"]}}
                    env["STEER_TEST_SUB"] = json.dumps({"outbounds": [None, other, ob]})
                    if mode == "packet-up":
                        padding_yaml = (f"x-padding-obfs-mode: true, x-padding-placement: {a.padding_place}, "
                                        "x-padding-method: tokenish, x-padding-key: lab, x-padding-header: X-Lab-Pad, "
                                        if pad else "")
                        env["STEER_TEST_SUB"] = ("proxies:\n  - {type: vless, uuid: " + user +
                            ", server: test.example, port: 443, network: xhttp, tls: true, servername: localhost, "
                            "xhttp-opts: {" + padding_yaml + "path: '/lab?key=1', host: front.example, "
                            "sc-max-each-post-bytes: 24, headers: {X-Lab: ready}, x-padding-bytes: " + a.xhttp_padding + "}}")
                    if mode == "stream-one":
                        extra = quote_plus(json.dumps({**pad, "noGRPCHeader": True, "headers": {"X-Lab": "ready"}}))
                        link = (f"vless://{user}@test.example:{port}?type=xhttp&mode=stream-one&host=front.example"
                                "&security=tls&sni=localhost&path=%2Flab%3Fkey%3D1&x_padding_bytes=" + a.xhttp_padding +
                                "&extra=" + extra)
                        env["STEER_TEST_SUB"] = base64.b64encode(link.encode()).decode()
                    if a.xmux:
                        extra = client["xhttpSettings"]["extra"]
                        extra.update(xmux={"maxConcurrency": 4}, scMaxEachPostBytes=16, scMinPostsIntervalMs=75)
                        if mode != "stream-one":
                            extra["downloadSettings"] = dict(address="down.example", port=down_port,
                                network="xhttp", security="tls", tlsSettings=dict(serverName="localhost", alpn=["h2"]),
                                xhttpSettings=dict(host="front.example", path="/lab?key=1",
                                    xPaddingBytes=a.xhttp_padding, xmux={"maxConcurrency": 4}, **pad))
                        env["STEER_TEST_SUB"] = json.dumps({"outbounds": [ob]})
                        env["STEER_TEST_XMUX"] = "1"
                subprocess.run(command,check=True,timeout=15,env=env)
                print(mode,"REALITY" if a.reality else "real TLS", peer, "echo-after-EOF" if a.halfclose else "echo", "PASS",flush=True)
        except Exception:
            print((work/"server.log").read_text(errors="replace"),flush=True)
            raise
        finally:
            if forward:
                forward.shutdown()
                forward.server_close()
            if relay:
                relay.terminate()
                try: relay.wait(timeout=5)
                except subprocess.TimeoutExpired: relay.kill(); relay.wait(timeout=5)
            server.terminate()
            try:server.wait(timeout=5)
            except subprocess.TimeoutExpired:server.kill();server.wait(timeout=5)
            echo.shutdown()
            if mask:mask.shutdown();mask.server_close()
            if mask_process:
                mask_process.terminate()
                try:mask_process.wait(timeout=5)
                except subprocess.TimeoutExpired:mask_process.kill();mask_process.wait(timeout=5)
