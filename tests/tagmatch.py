"""Модель, исходная спека и развёрнутый status — без сетевых проб."""
import json, os, subprocess, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as d:
    spec = Path(d, 'spec.json')
    def run(cmd, ok=True):
        r = subprocess.run([os.environ.get('STEER','./build/steer'), *cmd, '--spec', spec], capture_output=True)
        assert (r.returncode == 0) == ok, (cmd,r.stderr.decode())
        return json.loads(r.stdout) if ok else None
    outs = {'g': {'kind':'group','members':['b'],'members_tags':['LTE','Мобильный']},
            'a': {'kind':'interface','device':'lo','tags':['Мобильный']},
            'b': {'kind':'interface','device':'eth0','tags':['LTE']}}
    def save(): spec.write_text(json.dumps({'version':2,'outputs':outs},ensure_ascii=False))
    for pick in ('order','latency','balance','manual'):
        outs['g']['pick'] = pick
        save()
        assert run(['status','--state-dir',d])['outputs']['g']['group']['members'] == ['b','a']
    del outs['g']['members']; outs['b']['tags']=['X']; save()
    assert run(['status','--state-dir',d])['outputs']['g']['group']['members'] == ['a']
    assert run(['spec','source','--json'])['outputs'] == outs
    outs['c']={'kind':'interface','device':'test0','tags':['LTE']}; save()
    assert run(['status','--state-dir',d])['outputs']['g']['group']['members'] == ['a','c']
    del outs['c']
    outs['a']['tags']=['true','123','LTE']; save()
    for cmd in ('source','convert'):
        assert run(['spec',cmd,'--json'])['outputs']['a']['tags'] == outs['a']['tags']
    for bad in [True,123,1.25,None,{},[],'','Ж'*33,'a\nb','\u0081']:
        outs['a']['tags']=[bad]; save(); run(['spec','source','--json'],False)
    outs['a']['tags']=['другой']; save(); run(['status','--state-dir',d],False)
print('tagmatch: ok')
