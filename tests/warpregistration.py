"""No network: the linked provider only records the method and synthesizes a response."""
import email.utils
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

binpath = Path(sys.argv[1]).resolve()

def call(d, at, name='one', mq=0, **env):
    return sp.run([binpath, d, d/name, str(mq)], text=True, capture_output=True,
                  env=dict(UP=str(at), **env), timeout=5).stdout.splitlines()

def router():
    return tempfile.TemporaryDirectory()

# The plugin-settings root may move; the router ledger must not follow it.
for custom in (False, True):
    with router() as tmp:
        d = Path(tmp)
        base = d / ('alternate' if custom else 'plugins')
        folder = base / 'conf/warpbox'
        folder.mkdir(parents=True)
        (folder / 'settings.json').write_text('{"registration_policy":{"min_interval_s":600}}')
        env = {'STEER_PLUGINS_ETC': str(base)} if custom else {}
        assert call(d, 1, **env)[-1] == 'ok'
        assert call(d, 121, 'two', **env) == ['rate_limited']
        assert call(d, 601, 'two', **env)[-1] == 'ok'

# Even a successful POST is unsafe if it returns the active device's id.
with router() as tmp:
    d = Path(tmp)
    opts = dict(SLOT='cf.1', ACTIVE_ID='long-test-id-1234567')
    assert call(d, 1, mq=1, **opts) == ['POST', 'register_outcome_unknown']
    assert call(d, 86401, mq=1, **opts) == ['register_outcome_unknown']

for step in ('POST', 'enable', 'enroll'):
    with router() as tmp:
        d = Path(tmp)
        seen = call(d, 1, mq=1, FAIL=step, HTTP='429', RETRY='900', EXTERNAL='yes')
        assert seen[-2:] == [step, 'rate_limited'], seen
        assert call(d, 900, 'other') == ['rate_limited']
        again = call(d, 901, mq=1)
        assert again[-1] == 'ok' and ('POST' in again) == (step=='POST'), again
        assert call(d, 901, mq=1) == ['ok']
        assert (d/'one').stat().st_mode & 0o777 == 0o600

with router() as tmp:
    d = Path(tmp)
    date = email.utils.formatdate(time.time()+1800, usegmt=True)
    assert call(d, 1, FAIL='POST', HTTP='429', RETRY=date)[-1]=='rate_limited'
    assert call(d, 1700)==['rate_limited']
    assert call(d, 1802)[-1]=='ok'

with router() as tmp:
    d = Path(tmp)
    for i, t in enumerate([1, 301, 1201, 4801, 26401]):
        assert call(d, t, FAIL='POST', HTTP='429') == ['POST','rate_limited']
        delay = [300,900,3600,21600,21600][i]
        assert call(d, t+delay-1) == ['rate_limited']

with router() as tmp:
    d = Path(tmp)
    assert call(d, 0, FAIL='POST', EXTERNAL='yes')==['POST','register_outcome_unknown']
    assert call(d, 100000)==['register_outcome_unknown']

with router() as tmp:
    d=Path(tmp)
    for i in range(12):
        assert call(d, 120*i, str(i))==['POST','enable','ok']
    assert call(d, 86399, 'new')==['rate_limited']
    assert call(d, 86400, 'new')==['POST','enable','ok']

with router() as tmp:
    d=Path(tmp)
    assert call(d, 4000, SLOT='cf.1')[-1]=='ok'
    assert call(d, 60, 'other',BOOT='2')==['rate_limited']
    assert call(d, 86400-1,BOOT='2', SLOT='cf.1')==['rate_limited']
    assert call(d, 86400,BOOT='2', SLOT='cf.1')[-1]=='ok'

for held in ('POST','enable','enroll'):
    with router() as tmp:
        d=Path(tmp)
        p=sp.Popen([binpath,d,d/'one','1'],text=True,stdout=sp.PIPE,env=dict(UP='0', HOLD=held))
        try:
            while (line:=p.stdout.readline().strip())!=held: assert line
            assert call(d, 1000, 'concurrent')==['busy']
        finally:
            p.kill();p.wait()
        assert call(d, 20, 'concurrent')==['rate_limited']
        resumed=call(d, 500, mq=1)
        assert 'POST' not in resumed and resumed[-1]==('register_outcome_unknown' if held in ('POST','enroll') else 'ok'),resumed

print('offline registration: shared lock, rolling budgets, reboot, staged resume, kill and 429 on all steps OK')
