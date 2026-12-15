"""Проверка клиентского экспорта. Ключи и имена здесь синтетические."""
import base64
import json
import os
import time
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

steer = sys.argv[1]
private, public, psk = [base64.b64encode(bytes([i])*32).decode() for i in [3, 5, 9]]
secret = 'NO-KEY-IN-OUTPUT'
wg = f"""[Interface]
Address = 10.77.0.2/32, fd00::2/128
PrivateKey = {private}
[Peer]
PublicKey = {public}
PresharedKey = {psk}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:51820
"""
awg = wg.replace('[Peer]', """Jc=3
Jmin=20
Jmax=40
S1=8
S2=21
S3=44
S4=10
H1=100-199
H2=200-299
H3=300-399
H4=400-499
I1=<b 0xaaff><r 10>
I2=
PostUp = echo NO-KEY-IN-OUTPUT
[Peer]""")
vless = {'protocol': 'vless', 'settings': {'vnext': [{'address': 'vpn.example', 'port': 443,
         'users': [{'id': 'd139d01a-1075-4e9e-97e6-40ea94fabbaa', 'flow': 'xtls-rprx-vision', 'encryption': 'none'}]}]},
         'streamSettings': {'network': 'tcp', 'security': 'reality', 'realitySettings': {
             'serverName': 'cdn.example', 'shortId': '0421', 'fingerprint': 'chrome', 'publicKey': public[:-1]}}}
ss = {'protocol': 'shadowsocks', 'settings': {'servers': [{'address': 'ss.example', 'port': 443,
      'method': 'aes-256-gcm', 'password': secret}]}}
def item(name, key, client):
    return {'container': 'amnezia-'+name, key: {'last_config': json.dumps(client)}}
def packed(data):
    raw = json.dumps(data, ensure_ascii=False).encode()
    return struct.pack('>I', len(raw))+zlib.compress(raw)
def link(b):
    return b'vpn://'+base64.urlsafe_b64encode(b)
def run(data, *args, error=''):
    p = subprocess.run([steer, 'amnezia-import', *args], input=data, capture_output=True)
    for x in [private, public, psk, secret, 'vpn://']:
        assert x.encode() not in p.stdout+p.stderr
    if error:
        assert p.returncode > 0 and not p.stdout and error.encode() in p.stderr, (p.returncode, p.stderr)
    else:
        assert p.returncode == 0, (p.returncode, p.stderr)
        return json.loads(p.stdout)['outputs']

out = {'hostName': 'edge.example', 'password': secret, 'description': 'Москва', 'containers': [
    item('awg2','awg',{'config':awg,'mtu':'1340'}),
    item('wireguard','wireguard',{'client_priv_key':private,'server_pub_key':public,'psk_key':psk,
                                  'client_ip':'10.8.0.2','port':51820,'allowed_ips':['10.0.0.0/8','::/0']}),
    item('xray','xray',{'outbounds':[vless,{'protocol':'freedom'}]}),
    item('ssxray','ssxray',{'config':json.dumps({'outbounds':[ss]})})]}
profile = link(packed(out))
assert run(wg.encode()) == run(b'\xef\xbb\xbf'+awg.encode()) == {'amnezia-1':{'kind':'awg'}}
assert run(link(packed({'containers':[item('awg','awg',{'config':awg})]}))) == run(awg.encode())
assert run(profile) == run(profile.rstrip(b'=')+b'\n')
with tempfile.TemporaryDirectory() as d:
    path = Path(d)
    for sub in [{'api_config': {'auth_data': {'api_key':secret}}}, {'auth_data':{'api_key':secret}, 'containers':[]}]:
        run(link(packed(sub)),d,error='это ключ подписки Amnezia; экспортируйте в приложении Amnezia конфиг AmneziaWG и импортируйте его')
    for name, why in [('openvpn','OpenVPN'),('openvpn-cloak','Cloak'),('ipsec','IKEv2'),('ikev2','IKEv2'),(secret,'неизвестный')]:
        run(link(packed({'containers':[out['containers'][0],item(name,name,{})]})),d,error=why)
    for malformed in [wg.replace(private,secret),awg.replace('200-299','155-299'),awg.replace('r 10','r 100000')]:
        run(malformed.encode(),d,error='неверная конфигурация')
    b = packed(out)
    for data in [b[:-1], b+b'!', b[:-1]+bytes([b[-1]^1]), b'\xff'*4+b[4:], b'\0\0\0\x01'+b[4:], b'']:
        run(link(data),d,error='повреждена ссылка')
    run(b'vpn://!!!!',d,error='повреждена ссылка')
    assert not list(path.iterdir())
    collision = path/'amnezia-2.conf'
    collision.write_text('произвольный файл')
    run(profile,d,error='свободные имена')
    assert list(path.iterdir()) == [collision] and collision.read_text()=='произвольный файл'
    collision.unlink()
    outputs = run(profile,d)
    assert len(outputs)==4
    a,w,v,s = outputs.values()
    assert a['kind']==w['kind']=='awg' and v['protocol']=='vless' and s['protocol']=='shadowsocks'
    assert all(f.stat().st_mode & 0o777 == 0o600 for f in path.iterdir())
    assert all(secret not in f.read_text() for f in path.iterdir())
    assert 'MTU = 1340' in Path(a['conf']).read_text()
    assert 'H4=400-499' in Path(a['conf']).read_text()
    assert 'Endpoint = edge.example:51820' in Path(w['conf']).read_text()
    assert json.loads(Path(v['subscription']).read_text()) == {'outbounds':[vless]}
    assert Path(s['subscription']).read_text()=='ss://'+base64.urlsafe_b64encode(('aes-256-gcm:'+secret).encode()).decode().rstrip('=')+'@ss.example:443\n'
    a['userspace']='required'
    spec = {'version':2,'outputs':outputs}
    p = subprocess.run([steer,'spec','convert','--json','--spec','-'],input=json.dumps(spec).encode(),capture_output=True)
    assert not p.returncode, p.stderr
    assert json.loads(p.stdout)['outputs']['amnezia-1']['userspace']=='required'
    for bad in ['bad','',True]:
        a['userspace']=bad
        p = subprocess.run([steer,'spec','convert','--json','--spec','-'],input=json.dumps(spec).encode(),capture_output=True)
        assert p.returncode > 0
    a['userspace']='required'
    if len(sys.argv)>2:
        for cmd,node,host in [('vless-nodes',v,b'vpn.example'),('proxy-nodes',s,b'ss.example')]:
            p = subprocess.run([sys.argv[2],cmd,node['subscription']], capture_output=True)
            assert p.returncode==0 and host in p.stdout, (cmd,p.returncode)
        (path/'test.dom').write_text('example.org')
        spec.update({'lists':{'test':{'domains_file':str(path/'test.dom')}},'rules':[{'to':['test'],'out':'amnezia-1'}]})
        a['on_fail']='drop'
        specfile=path/'test.yaml'
        specfile.write_text(json.dumps(spec))
        p = subprocess.run([sys.argv[2],'apply','--dry-run','--spec',specfile,'--state-dir',path/'state'],capture_output=True)
        assert not p.returncode and b'@amnezia-1_dom' in p.stdout and b'@amnezia-1_dom6' in p.stdout and not p.stderr, (p.returncode,p.stderr[:500].decode(errors='ignore'),p.stdout[:350].decode(errors='ignore'))
        # Тот же супервизор, что в службе роутера. RelayPath вынуждает
        # auto выбрать TUN, даже если на машине есть модуль AmneziaWG.
        relay = path/'auto.conf'
        relay.write_text(wg+f'RelayKey = {psk}\nRelayPath = 1177\n')
        specfile.write_text(json.dumps({'version':2,'outputs':{
            'forced':a, 'relay':{'kind':'awg','conf':str(relay)},
            'kernel':dict(w,userspace='off')}}))
        helper = path/'helper'
        helper.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> "$CALLS"\n')
        helper.chmod(0o700)
        calls = path/'calls'
        st = path/'state'
        proc = subprocess.Popen([sys.argv[2],'supervise','--spec',specfile,'--state-dir',st],
                env=dict(os.environ,STEER_SUPERVISE_EXE=str(helper),CALLS=str(calls)),
                stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        try:
            until = time.monotonic()+3
            while time.monotonic()<until and proc.poll() is None:
                if calls.exists() and len(calls.read_text().splitlines())>=2:
                    break
                time.sleep(0.02)
        finally:
            proc.terminate()
            proc.wait(timeout=6)
        assert not proc.returncode and calls.exists()
        assert sorted(calls.read_text().splitlines()) == [
            f'awg-userspace {name} --spec {specfile} --state-dir {st}' for name in ('forced','relay')]
        print('amnezia-import: плагины, список, on_fail, выбор помощников auto / required / off — OK')
print('amnezia-import: .conf, AWG, WG, VLESS Reality, Shadowsocks, спека v2, ошибки и защита ключей — OK')
