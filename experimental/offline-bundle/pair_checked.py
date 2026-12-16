"""Authenticated artifact selection and offline smoke before a stopped switch.

The Ed25519 public key is provisioned independently of the artifact. Keep
the original SHA-only development flow separate from checked activation.
"""
from contextlib import contextmanager
import http.client
import os
from pathlib import Path
import re
import secrets
import select
import socket
import struct
import subprocess
import tempfile

import bundle
from lan_profile import decode, encode, require, sha


def verify_release(root, manifest, public_key, signature):
    # Verify and parse the very same bytes. No subsequent read of the source
    # manifest or use of executables from the package during verification.
    der=bundle.read_file(public_key.parent,public_key.name)
    sig=bundle.read_file(signature.parent,signature.name)
    require(len(der)==44 and der[:12]==bytes.fromhex("302a300506032b6570032100")
            and len(sig)==64, "expected Ed25519 SPKI DER and raw detached signature")
    for dest,data in (("public",der),("signature",sig),
                      ("manifest",bundle.read_file(manifest.parent,manifest.name))):
        (root/dest).write_bytes(data)
    result=subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-rawin","-pubin",
                           "-keyform","DER","-inkey","public","-sigfile","signature","-in","manifest"],
                          cwd=root,env={},timeout=5,capture_output=True)
    require(result.returncode==0,"signature verification failed")
    return bundle.manifest(root/"manifest")


@contextmanager
def process(root,argv,child_setup=None):
    with subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                          cwd=root,env={},close_fds=True,preexec_fn=child_setup) as proc:
        try:
            require(select.select([proc.stdout],[],[],6)[0],"candidate readiness timeout")
            line=os.read(proc.stdout.fileno(),8192)
            require(line.endswith(b"\n") and proc.poll() is None,"candidate startup failed")
            yield proc,line
        finally:
            proc.terminate()
            try:
                status=proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise ValueError("candidate shutdown timeout") from None
        require(status==0,"candidate did not exit cleanly")


def ui_check(port,token,doc,revision=1):
    def call(method,path,headers):
        conn=http.client.HTTPConnection("127.0.0.1",port,timeout=4)
        try:
            conn.request(method,"/api/v1/"+path,b"{}" if method=="POST" else None,headers)
            reply=conn.getresponse()
            require(reply.status==200,"management smoke failed")
            return decode(reply.read(70000)),reply.getheader("Set-Cookie","").split(";")[0]
        finally:
            conn.close()
    auth,cookie=call("POST","login",{"Authorization":"Bearer "+token,
                      "Origin":f"http://127.0.0.1:{port}","Content-Type":"application/json"})
    require(auth.get("authenticated") is True and cookie,"candidate login failed")
    config,_=call("GET","config",{"Cookie":cookie})
    require(str(config.get("revision"))==str(revision) and
            (revision!=1 or config.get("document")==doc),"unexpected candidate state")


def receive(sock,count):
    data = bytearray()
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        require(chunk, "incomplete smoke response")
        data.extend(chunk)
    return bytes(data)


def traffic(doc):
    port=doc["inbounds"]["local"]["listen"]["port"]
    action=doc["outbounds"][doc["routing"]["default"]]["type"]
    with socket.socket() as sink,socket.create_connection(("127.0.0.1",port),timeout=3) as client:
        sink.settimeout(3)
        sink.bind(("127.0.0.1",0))
        sink.listen(1)
        client.sendall(b"\x05\x01\x00")
        require(receive(client,2)==b"\x05\x00","SOCKS greeting failed")
        client.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01"+struct.pack(">H",sink.getsockname()[1]))
        header=receive(client,4)
        require(header[:3]==(b"\x05\x02\x00" if action=="block" else b"\x05\x00\x00")
                and header[3] in (1,4),"candidate policy mismatch")
        receive(client,6 if header[3]==1 else 18)
        if action=="block":
            require(not select.select([sink],[],[],0.1)[0],"traffic reached blocked destination")
            return
        peer,_=sink.accept()
        with peer:
            peer.settimeout(3)
            payload=secrets.token_bytes(32)
            client.sendall(payload)
            require(receive(peer,32)==payload,"candidate upload failed")
            peer.sendall(payload[::-1])
            require(receive(client,32)==payload[::-1],"candidate download failed")


def smoke(root,code,state):
    token=secrets.token_hex(32)
    auth=root/"key"
    auth.write_text(token)
    auth.chmod(0o600)
    config=state/"local.json"
    doc=decode(config.read_bytes())
    control=root/"core.sock"
    with process(root,[code/"core","--config",config,"--control",control]) as (_,ready):
        require(ready.startswith(b"READY ") and decode(ready[6:]).get("runtimeReady") is True,
                "candidate is not ready")
        with process(root,[code/"ui","--port","0","--assets",code/"assets",
                           "--admin-file",auth,"--core-control",control]) as (_,addr):
            match=re.fullmatch(rb"http://127\.0\.0\.1:(\d+)/\n",addr)
            require(match,"unexpected UI address")
            ui_check(int(match[1]),token,doc)
            traffic(doc)


def activate(args):
    import pair_v27 as pair
    common=(args.prefix,args.generation,args.manifest,args.port)
    with tempfile.TemporaryDirectory(prefix="pair-check-") as directory:
        root=Path(directory)
        signed=verify_release(root,args.package_manifest,args.public_key,args.signature)
        inventory,files=pair.plan(*common,retain=args.retain_policy)
        path=pair.candidate_manifest(inventory,files,signed,args.out,args.expected)
        # Rebuild from the verified release and migration plan, pin both through install.
        expected={name:sha(data) for name,data in files.items()}
        expected.update(signed)
        pinned=root/"expected"
        pinned.write_bytes(encode(expected))
        require(bundle.manifest(path)==expected,"prepared manifest changed")
        def verify(code,state):
            pair.check_retained(code,state,inventory)
            smoke(root,code,state)
            require(pair.plan(*common,retain=args.retain_policy)[0]==inventory,"legacy input changed during candidate smoke")
            bundle.verify_offline(args.prefix,"generations/"+code.name,pinned)
            for name,data in files.items():
                if name.startswith("state/"):
                    require(bundle.read_file(state,name[6:])==data,"candidate state changed")
        bundle.install(args.prefix,args.out/"files",pinned,before_switch=verify)
