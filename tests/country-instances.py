"""Модель, apply-plan и конфиг помощника; без TUN и обращений к подписке в сети."""
import json
import os
from pathlib import Path
import subprocess
import shlex
import sys
from urllib.parse import quote
import tempfile

with tempfile.TemporaryDirectory() as work:
    w = Path(work)
    plugins = w / 'plugins'
    subprocess.run(['sh', 'tests/plugroot.sh', plugins], check=True)
    env = dict(os.environ, STEER_PLUGINS_ROOT=str(plugins), STEER_PLUGINS_ETC=str(w/'etc'))
    # Проверяем именно {conf}, переданный ядром, не копируем отбор кандидатов в тест.
    helper = plugins / 'vless/bin/vless'
    helper.unlink()
    helper.write_text('#!/bin/sh\nif [ "$1" = check ]; then exec cat >/dev/null; fi\nfor last do :; done\ncat "$last"\n')
    helper.chmod(0o755)
    out = {'v': dict(kind='tunnel', protocol='vless', subscription='./sub', nodes=[0,1,'LTE'],
                     only=['FI','PL'], exclude_name='test', only_name='LTE', tags=['mobile'], device='base0', over='underlay'),
           'underlay': dict(kind='interface',device='lo'),
           'a': dict(kind='group', members=['v'], only=['DE','FI']),
           'b': dict(kind='group', members_tags=['mobile'], only=['FI','DE']),
           'c': dict(kind='group', members=['v'], exclude='FI'),
           'd': dict(kind='group', members=['v'], only='FR')}
    spec = w/'spec.json'
    def save():
        spec.write_text(json.dumps(dict(version=2,outputs=out,rules=[dict(name='base',to='all',out='v'),dict(name='auto',to='all',out='a')])))
    def call(*args, ok=True):
        r = subprocess.run(['build/steerd',*args,'--spec',spec,*(['--state-dir',w/'state'] if args[0]!='spec' else [])],
                           env=env,capture_output=True,text=True,timeout=10)
        if args[0]=='diag':
            assert r.returncode in (0,1), (args,r.stdout,r.stderr)
        else:
            assert (r.returncode==0) == ok, (args,r.stdout,r.stderr)
        return r.stdout if ok else r.stderr
    def obj(*args): return json.loads(call(*args))
    save()
    call('apply','--dry-run')
    s = obj('status')['outputs']
    def inst(g): return s[g]['group']['instances']['v']['output']
    a,b,c,d = map(inst,'abcd')
    assert a==b and len({a,c,d})==3 and len(s)==9
    assert 'не пересекаются' in s[d]['unavail']['why']
    notes=[row['what'] for row in obj('diag')['checks'] if row['id']=='country_instance' and row['verdict']=='note']
    assert all(any(n in text for text in notes) for n in (a,c,d))
    assert {a,c,'base0'} <= set(call('outputs','--kind','vless','--devices').split())
    v,fi,pl = (obj('vless-nodes',n)['output'] for n in ('v',a,c))
    assert len({x['mark'] for x in (v,fi,pl)})==len({x['device'] for x in (v,fi,pl)})==3
    assert v['keys']['only']==['FI','PL'] and fi['keys']['only']==['FI'] and pl['keys']['only']==['PL']
    for key in ('subscription','nodes','only_name','exclude_name'):
        assert v['keys'][key]==fi['keys'][key]==pl['keys'][key]
    name='🇫🇮 📱 ⭐️ ✨ Мобильный узел Финляндия #1'
    state=w/'state/plugin/vless'; state.mkdir(parents=True,exist_ok=True)
    (state/(a+'.status.json')).write_text(json.dumps(dict(pid=os.getpid(),node=name,node_cc='PL',active=[dict(name=name)],
        exits=[dict(node=name,cc='FI',at=100,ip='192.0.2.1')]),ensure_ascii=False))
    s=obj('status')['outputs']; g=s['a']['group']
    assert g['members']==['v'] and g['countries']['members']=={'v':'FI'} and g['countries']['sources']=={'v':'exit'}
    assert g['instances']['v']['node']==s[a]['exits'][0]['node']==s[a]['vless']['active'][0]['name']==s[a]['vless']['node']==name
    assert obj('spec','source','--json')['outputs']==out
    # Необязательный сквозной прогон с пакетным помощником (в т.ч. через загрузчик musl).
    if len(sys.argv)>1:
        sub = Path(v['keys']['subscription'])
        assert sub.is_relative_to(w), sub
        sub.parent.mkdir(parents=True,exist_ok=True)
        names=['🇵🇱 LTE Польша',name+' LTE']
        sub.write_text(''.join(f'vless://11111111-1111-4111-8111-111111111111@192.0.2.{i+1}:443?security=tls&sni=a.test#{quote(n)}\n' for i,n in enumerate(names)))
        helper.write_text('#!/bin/sh\nexec '+shlex.join(sys.argv[1:])+' "$@"\n')
        for output,expected in [('v',names),(a,names[1:]),(c,names[:1])]:
            nodes=obj('vless-nodes',output)['nodes']
            assert [n['name'] for n in nodes if not n.get('excluded')]==expected, nodes
    out[a]=dict(kind='direct'); save(); assert 'уже занято' in call('outputs',ok=False); del out[a]
    for i in range(33): out['g'+str(i)]=dict(kind='group',members=['v'],only=chr(65+i//26)+chr(65+i%26))
    save(); assert 'более 32' in call('outputs',ok=False)
print('country-instances: ok')
