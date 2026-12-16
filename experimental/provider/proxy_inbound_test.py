#!/usr/bin/env python3
"""D4. Independent client, lab listener and one isolated service per case."""
from contextlib import contextmanager
import base64
import hashlib
import os
from pathlib import Path
import select
import socket
import ssl
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import subprocess
import sys
import tempfile
import uuid

from named_tls_xray_test import certs
from socks_provider_test import V4, address, associate, command, connect, echo, exact, exchange, local_socket, login, peer_process
from vless_inbound_xray_test import XRAY_SHA256
from vless_variants_test import SING_SHA256

IDENTITY = "ca31eae9-9b96-420e-8413-d22f6153989c"
BODY = bytes(range(256))*257
MODERN = "2022-blake3-"


def credentials(method):
    if method == "vmess":
        return uuid.UUID(IDENTITY).hex, IDENTITY
    if method.startswith(MODERN):
        key = bytes(range(16 if "128" in method else 32))
        return key.hex(), base64.b64encode(key).decode()
    if method == "http":
        return "dTpw", "p"
    return "test-pass", "test-pass"


@contextmanager
def listener(binary, method, port, mode, d, relay=None):
    secret, _ = credentials(method)
    env = dict(os.environ, STEER_D4_SECRET=secret, STEER_LAB_CERT=str(d/"leaf.pem"),
               STEER_LAB_KEY=str(d/"leaf.key"))
    if relay:
        env["STEER_D4_RELAY"] = relay.hex()
    with subprocess.Popen([binary, method, str(port), mode], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        try:
            assert select.select([proc.stdout], [], [], 5)[0]
            line = proc.stdout.readline()
            assert line.startswith("READY "), (method,mode,line)
            yield int(line.split()[1])
        finally:
            proc.stdin.close()
            try:
                assert proc.wait(timeout=6)==0
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


@contextmanager
def client(binary, method, port, mode, d, cipher, sing=False, relay=None):
    with local_socket(socket.SOCK_STREAM, V4) as reserve:
        entry=reserve.getsockname()[1]
    _, password = credentials(method)
    if relay:
        password=base64.b64encode(relay).decode()+":"+password
    if sing:
        out=dict(type="shadowsocks",server=V4,server_port=port,method=method,password=password)
        config=dict(log=dict(disabled=True),inbounds=[dict(type="socks",listen=V4,listen_port=entry)],
                    outbounds=[out])
    else:
        stream=dict(network="tcp",security="none")
        if mode=="tls":
            stream.update(security="tls",tlsSettings=dict(serverName="origin.test",minVersion="1.3",
                disableSystemRoot=True,certificates=[dict(usage="verify",certificateFile=str(d/"good.pem"))]))
        node=dict(address=V4,port=port)
        if method=="vmess":
            node["users"]=[dict(id=password,security=cipher)]
            out=dict(protocol="vmess",settings=dict(vnext=[node]))
        else:
            if method.startswith("http"):
                if method=="http":
                    node["users"]=[dict(user="u",**{"pass":password})]
                protocol="http"
            elif method=="trojan":
                protocol="trojan"
                node["password"]=password
            else:
                protocol="shadowsocks"
                node.update(method=method,password=password)
            out=dict(protocol=protocol,settings=dict(servers=[node]))
        out["streamSettings"]=stream
        config=dict(log=dict(loglevel="none"),inbounds=[dict(listen=V4,port=entry,protocol="socks",
                    settings=dict(auth="noauth",udp=True,ip=V4))],outbounds=[out])
    with peer_process(binary,"-c" if sing else "-config",config,entry) as proxy:
        yield proxy


def trial(host,peer,d,method,mode,udp=False,cipher=None,sing=False,relay=None):
    case=(method, mode, "UDP" if udp else "TCP", cipher, "EIH" if relay else "", peer.name)
    print("RUN", *case,flush=True)
    with echo(socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as (port,traffic), \
         listener(host,method,port,mode,d,relay) as srv, \
         client(peer,method,srv,mode,d,cipher,sing,relay) as proxy:
        if udp:
            with associate(proxy) as (_,sock,remote):
                for payload in (b"first",bytes(range(256))*4,b"end"):
                    exchange(sock,remote,V4,port,payload)
            assert len(traffic)==3
        else:
            with connect(proxy) as s:
                login(s)
                assert command(s,1,address(V4,port))[0]==0
                s.sendall(BODY)
                assert exact(s,len(BODY))==BODY
    print("PASS", *case,flush=True)


def plain(host,d):
    for name in (False,True):
        with echo(socket.SOCK_STREAM,after_fin=True) as (port,_),listener(host,"socks4",port,"tcp",d) as srv,connect(srv) as s:
            dest=b"\0\0\0\1u\0destination.test\0" if name else b"\x7f\0\0\1u\0"
            s.sendall(b"\4\1"+port.to_bytes(2,"big")+dest+BODY)
            assert exact(s,8)[1]==90
            s.shutdown(socket.SHUT_WR)
            assert exact(s,len(BODY)+10)==b"after-fin:"+BODY[::-1]
    print("PASS SOCKS4 and SOCKS4a",flush=True)


def denied(stream,wire):
    try:
        stream.sendall(wire)
        stream.shutdown(socket.SHUT_WR)
        assert not stream.recv(1)
    except (BrokenPipeError,ConnectionResetError):
        pass


def negatives(host,d):
    with local_socket(socket.SOCK_STREAM,V4) as sink:
        sink.listen()
        port=sink.getsockname()[1]
        with listener(host,"http",port,"tcp",d) as srv:
            for dest,auth,expected in ((port,"dTp4",407), (port-1,"dTpw",0)):
                with connect(srv) as s:
                    name=f"{V4}:{dest}"
                    s.sendall((f"CONNECT {name} HTTP/1.1\r\nHost: {name}\r\n"
                               f"Proxy-Authorization: Basic {auth}\r\n\r\n").encode())
                    reply=s.recv(512)
                    assert (reply.startswith(b"HTTP/1.1 407") if expected else not reply)
        with listener(host,"trojan",port,"tls",d) as srv,connect(srv) as s:
            ctx=ssl.create_default_context(cafile=str(d/"good.pem"))
            with ctx.wrap_socket(s,server_hostname="origin.test") as tls:
                tls.sendall(b"a"*56+b"\r\n\1"+address(V4,port)+b"\r\n")
                assert not tls.recv(1)
        with listener(host,"vmess",port,"tcp",d) as srv,connect(srv) as s:
            denied(s,os.urandom(42))
        assert not select.select([sink],[],[],0.1)[0]
        with listener(host,"aes-128-gcm",port,"tcp",d) as srv:
            salt=os.urandom(16)
            master=hashlib.md5(b"test-pass").digest()
            key=HKDF(algorithm=hashes.SHA1(),length=16,salt=salt,info=b"ss-subkey").derive(master)
            body=address(V4,port)+b"first"
            aes=AESGCM(key)
            frame=salt+aes.encrypt(bytes(12),len(body).to_bytes(2,"big"),None)
            frame+=aes.encrypt(b"\1"+bytes(11),body,None)
            with connect(srv) as s:
                denied(s,frame[:-1]+bytes([frame[-1]^1]))
            assert not select.select([sink],[],[],0.1)[0]
            with connect(srv) as s:
                for byte in frame:
                    s.sendall(bytes([byte]))
                assert select.select([sink],[],[],2)[0]
                with sink.accept()[0] as out:
                    assert exact(out,5)==b"first"
            with connect(srv) as s:
                denied(s,frame)
            assert not select.select([sink],[],[],0.1)[0]
    for method,mode in [("trojan","tcp"),(MODERN+"aes-128-gcm","udp")]:
        env=dict(os.environ,STEER_D4_SECRET=credentials(method)[0])
        assert subprocess.run([host,method,"12345",mode],env=env,stdin=subprocess.DEVNULL,
                              timeout=3).returncode==2
    print("PASS auth, target policy, corrupted tag, split first chunk, replay and unsupported modes",flush=True)


def main(host,xray,sing):
    # Exercise VMess command 2. Xray otherwise wraps UDP in Mux.Cool.
    os.environ["XRAY_CONE_DISABLED"]="true"
    assert hashlib.sha256(xray.read_bytes()).hexdigest()==XRAY_SHA256
    assert hashlib.sha256(sing.read_bytes()).hexdigest()==SING_SHA256
    with tempfile.TemporaryDirectory() as td:
        d=Path(td)
        certs(d)
        negatives(host,d)
        plain(host,d)
        for method in ("http-noauth","http"):
            for mode in ("tcp","tls"):
                trial(host,xray,d,method,mode)
        for udp in (False,True):
            trial(host,xray,d,"trojan","tls",udp)
            for cipher in ("aes-128-gcm","chacha20-poly1305"):
                trial(host,xray,d,"vmess","tcp",udp,cipher)
            for method in ("aes-128-gcm","aes-256-gcm","chacha20-ietf-poly1305","none"):
                trial(host,sing if method=="none" else xray,d,method,"udp" if udp else "tcp",udp,sing=method=="none")
        for cipher in ("aes-128-gcm","aes-256-gcm","chacha20-poly1305"):
            trial(host,xray,d,MODERN+cipher,"tcp")
        trial(host,xray,d,MODERN+"aes-128-gcm","tcp",relay=bytes(range(16,32)))


if __name__=="__main__":
    main(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
