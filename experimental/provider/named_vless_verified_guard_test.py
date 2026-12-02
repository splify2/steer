#!/usr/bin/env python3
"""Private verifier pins survive public timeout, rejected Apply, and stop."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import time

from named_vless_capacity_test import metrics
from named_tls_xray_test import certs, xray
from named_vless_verified_test import FLAG, UUID, config
from prototype_hy2_outbound_test import closed_status
from prototype_test import control
from socks_loopback_test import connect, exact, greeting, request


def held(binary, directory, doc, via, target, stop, durable=False):
    d=Path(directory); seed=d/'seed'; seed.write_text(json.dumps(doc)); ctl=d/'ctl'
    args=[binary,'--config',seed,'--control',ctl,FLAG]
    if durable:
        state=d/f'state-{int(stop)}'; state.mkdir(mode=0o700)
        args+=['--state-dir',state]
    def record(revision):
        if not durable: return None
        raw=(state/'config.json').read_bytes()
        assert json.loads(raw)=={'revision':revision,'format':'steer-spec-v3','document':doc}
        return raw
    with contextlib.ExitStack() as stack:
        owner, child=socket.socketpair(); stack.enter_context(owner); stack.enter_context(child)
        owner.settimeout(8)
        env=dict(os.environ, STEER_TEST_UUID=UUID, LAB_CA_A=str(d/'good.pem'), STEER_TEST_VERIFIER_FD=str(child.fileno()))
        p=subprocess.Popen(args,env=env,pass_fds=(child.fileno(),),
                           stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        child.close()
        try:
            assert select.select([p.stdout],[],[],5)[0] and p.stdout.readline().startswith(b'READY ')
            with connect(via) as client:
                client.settimeout(9); greeting(client); client.sendall(request(target)); assert exact(owner,1)==b'V'
                # Revision 2 prepares its own trust on the config worker, not the held TLS worker.
                pid,_=closed_status(ctl); before=metrics(pid)['fd']
                first=record(1)
                assert control(ctl,'APPLY',doc,1)[0]==503 and exact(owner,1)==b'U'
                end=time.monotonic()+2
                while True:
                    _,st=closed_status(ctl); assert st['revision']==1
                    if st['retainedGenerations']==1 and metrics(pid)['fd']==before: break
                    assert time.monotonic()<end; time.sleep(.01)
                assert record(1)==first
                assert control(ctl,'APPLY',doc,1)[0]==200
                second=record(2)
                # Host client and backend both own a five-second deadline.
                # Either host EOF or an explicit SOCKS timeout is valid, never success.
                wire=bytearray()
                while part:=client.recv(64):
                    wire.extend(part); assert len(wire)<=10
                assert wire in (b'', b'\x05\x06\x00\x01'+bytes(6))
            end=time.monotonic()+3
            while True:
                _,st=closed_status(ctl)
                if st['activeClients']==0: break
                assert time.monotonic()<end; time.sleep(.01)
            assert st['retainedGenerations']==2 and st['revision']==2
            assert control(ctl,'APPLY',doc,2)[0]==503
            assert record(2)==second
            if stop:
                p.terminate()
                end=time.monotonic()+2
                while ctl.exists():
                    # Control socket can remain named while no longer listening.
                    with socket.socket(socket.AF_UNIX) as probe:
                        if probe.connect_ex(str(ctl)): break
                    assert time.monotonic()<end; time.sleep(.01)
                assert p.poll() is None
            owner.sendall(b'R'); assert exact(owner,1)==b'S', 'late REAL certificate verification failed'
            if not stop:
                end=time.monotonic()+3
                while closed_status(ctl)[1]['retainedGenerations']!=1:
                    assert time.monotonic()<end; time.sleep(.01)
                assert control(ctl,'APPLY',doc,2)[0]==200
                p.terminate()
            output,err=p.communicate(timeout=6); assert p.returncode==0 and not output and not err and not ctl.exists(), (p.returncode,err)
            if stop: assert record(2)==second
            else: record(3)
        finally:
            if p.poll() is None: p.kill(); p.communicate(timeout=3)
    print(json.dumps(dict(durable=durable,held_verifier=True,public_clients=0,retained=2,third_apply=503,
                          partial_upper_rollback=503,actual_late_verify='OK',stop_before_release=stop,exit=0)))


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--probe',required=True); ap.add_argument('--xray',required=True); ap.add_argument('--durable', action='store_true'); a=ap.parse_args()
    assert socket.if_nameindex()==[(1,'lo')]
    with tempfile.TemporaryDirectory() as tmp,socket.socket() as target:
        d=Path(tmp); certs(d,'a.test'); target.bind(('127.0.0.1',0)); target.listen(2); port=target.getsockname()[1]
        with xray(a.xray,d,port,True) as peer:
            doc,via=config(peer[0]);
            for stop in (False,True): held(a.probe,tmp,doc,via,port,stop,a.durable)
        assert not select.select([target],[],[],0)[0], 'late verifier published a cancelled stream'


if __name__=='__main__': main()
