#!/usr/bin/env python3
"""Fill outbound variants missing in the pinned Xray fixture with sing-box."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from named_tls_xray_test import certs
from socks_provider_test import local_socket, V4, peer_process
from vless_variants_test import SING_SHA256


class HTTP(socketserver.StreamRequestHandler):
    def handle(self):
        if self.rfile.readline().startswith(b"GET / "):
            while self.rfile.readline().strip():
                pass
            self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nOK-PXY\n")


class UDP(socketserver.DatagramRequestHandler):
    def handle(self):
        self.wfile.write(b"echo:"+self.rfile.read())


@contextmanager
def target(udp):
    server, handler = (socketserver.UDPServer,UDP) if udp else (socketserver.TCPServer,HTTP)
    with server((V4,0),handler) as service:
        thread=threading.Thread(target=service.serve_forever,args=(.05,))
        thread.start()
        try:
            yield service.server_address[1]
        finally:
            service.shutdown()
            thread.join(2)
            assert not thread.is_alive()


def check(probe,peer,d,name,udp):
    with local_socket(socket.SOCK_STREAM,V4) as reserve:
        port=reserve.getsockname()[1]
    incoming=dict(listen=V4,listen_port=port)
    if name=="https":
        incoming.update(type="http",users=[dict(username="u", password="p")],
                        tls=dict(enabled=True,certificate_path=str(d/"leaf.pem"),key_path=str(d/"leaf.key")))
        pin=hashlib.sha256(ssl.PEM_cert_to_DER_cert((d/"leaf.pem").read_text())).hexdigest()
        url=f"https://u:p@localhost:{port}?sni=origin.test&pcs={pin}"
    elif name=="vmess":
        identity="ca31eae9-9b96-420e-8413-d22f6153989c"
        incoming.update(type=name,users=[dict(uuid=identity)])
        config=dict(v="2",ps="t",add="localhost",port=str(port),id=identity,aid="0",
                    scy="chacha20-poly1305",net="tcp",path="",tls="")
        url="vmess://"+base64.b64encode(json.dumps(config).encode()).decode()
    else:
        password=base64.b64encode(bytes(range(32))).decode() if name.startswith("2022") else "test-pass"
        incoming.update(type="shadowsocks",method=name,password=password)
        url=f"ss://{name}:{password}@localhost:{port}"
    config=dict(log=dict(disabled=True),inbounds=[incoming],outbounds=[dict(type="direct")])
    env=dict(os.environ,PX_EXPECT="echo:" if udp else "OK-PXY")
    transport="udp" if udp else "tcp"
    with target(udp) as dest,peer_process(peer,"-c",config,port):
        result=subprocess.run([probe,url,transport,V4,str(dest),"3"],capture_output=True,env=env,timeout=20)
        assert not result.returncode,(name,transport,result.returncode)
    print("PASS C to sing-box",name,transport,flush=True)


def main(probe,peer):
    assert hashlib.sha256(peer.read_bytes()).hexdigest()==SING_SHA256
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        certs(d)
        for name in ("none","chacha20-ietf-poly1305","aes-128-gcm","vmess","2022-blake3-aes-256-gcm","https"):
            check(probe,peer,d,name,False)
            if name!="https" and not name.startswith("2022"):
                check(probe,peer,d,name,True)


if __name__=="__main__":
    main(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
