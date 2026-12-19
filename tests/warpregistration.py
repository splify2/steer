"""No network: the linked provider only records the method and synthesizes a response."""
import email.utils
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

binpath = Path(sys.argv[1]).resolve()

def call(d, at, name='one', mq=0, default=False, **env):
    # С 2.7.7 запас santa-atmo.ru по умолчанию включён; стенды ниже проверяют путь без него и
    # потому пишут local_key_only, если сами не положили настройку (default=True — не писать).
    own = d/'plugins/conf/warpbox/settings.json'
    if not default and not own.exists():
        own.parent.mkdir(parents=True, exist_ok=True)
        own.write_text('{"registration_policy":{"fallback":"local_key_only"}}')
    proc = sp.run([binpath, d, d/name, str(mq)], text=True, capture_output=True,
                  env=dict(UP=str(at), **env), timeout=5)
    assert proc.returncode in (0, 1), proc.stderr
    return proc.stdout.splitlines()

def router():
    return tempfile.TemporaryDirectory()

# The plugin-settings root may move; the router ledger must not follow it.
for custom in (False, True):
    with router() as tmp:
        d = Path(tmp)
        base = d / ('alternate' if custom else 'plugins')
        folder = base / 'conf/warpbox'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / 'settings.json').write_text('{"registration_policy":{"min_interval_s":600,"fallback":"local_key_only"}}')
        env = {'STEER_PLUGINS_ETC': str(base)} if custom else {}
        assert call(d, 1, **env)[-1] == 'ok'
        assert call(d, 121, 'two', **env) == ['rate_limited']
        assert call(d, 601, 'two', **env)[-1] == 'ok'

# 2.7.8: исчерпанный лимит роутера не закрывает запас santa-atmo — тот не регистрирует устройство у
# Cloudflare и лимит не тратит. Квитанция лимита при этом не пишется: следующий POST ждёт как раньше.
with router() as tmp:
    d = Path(tmp)
    folder = d / 'plugins/conf/warpbox'
    folder.mkdir(parents=True, exist_ok=True)
    (folder / 'settings.json').write_text('{"registration_policy":{"min_interval_s":600}}')
    assert call(d, 1)[-1] == 'ok'
    seen = call(d, 121, 'two')
    assert seen[0] == 'external' and seen[-1].startswith('rate_limited: santa-atmo.ru'), seen
    assert call(d, 601, 'two')[-1] == 'ok'

# Две настройки одного лимита нельзя свести к первой по порядку.
for raw in ('{"registration_policy":{"min_interval_s":120,"min_interval_s":900}}',
            '{"registration_policy":{},"registration_policy":{"router_max_24h":1}}',
            '{"registration_policy":{"builtin_bootstrap":false,"builtin_bootstrap":true}}',
            '{"registration_policy":{"builtin_bootstrap":"false"}}',
            '{"registration_policy":{"fallback":"allow_external_key","fallback":"local_key_only"}}'):
    with router() as tmp:
        d = Path(tmp)
        folder = d / 'plugins/conf/warpbox'
        folder.mkdir(parents=True, exist_ok=True)
        (folder/'settings.json').write_text(raw)
        seen = call(d, 1)
        assert seen == ['io_error'], (raw, seen)

# Even a successful POST is unsafe if it returns the active device's id.
with router() as tmp:
    d = Path(tmp)
    opts = dict(SLOT='cf.1', ACTIVE_ID='long-test-id-1234567')
    assert call(d, 1, mq=1, **opts) == ['POST', 'register_outcome_unknown: api.cloudflareclient.com: 200']
    assert call(d, 86401, mq=1, **opts) == ['register_outcome_unknown']

for step in ('POST', 'enable', 'enroll'):
    with router() as tmp:
        d = Path(tmp)
        seen = call(d, 1, mq=1, FAIL=step, HTTP='429', RETRY='900', EXTERNAL='yes')
        expected = ['POST', 'POST'] if step == 'POST' else ['POST', 'enable', 'enroll'][:1 + ('POST','enable','enroll').index(step)]
        assert seen[:-1] == expected, seen
        assert seen[-1].startswith('rate_limited: ') and '429' in seen[-1], seen
        assert call(d, 900, 'other') == ['rate_limited']
        again = call(d, 901, mq=1)
        assert again[-1] == 'ok' and ('POST' in again) == (step=='POST'), again
        assert call(d, 901, mq=1) == ['ok']
        assert (d/'one').stat().st_mode & 0o777 == 0o600

with router() as tmp:
    d = Path(tmp)
    date = email.utils.formatdate(time.time()+1800, usegmt=True)
    assert call(d, 1, FAIL='POST', HTTP='429', RETRY=date)[-1].startswith('rate_limited: ')
    assert call(d, 1700)==['rate_limited']
    assert call(d, 1802)[-1]=='ok'

with router() as tmp:
    d = Path(tmp)
    for i, t in enumerate([1, 301, 1201, 4801, 26401]):
        assert call(d, t, SCRIPT='429,-1') == ['POST', 'POST',
            'rate_limited: api.cloudflareclient.com: 429; edge-client-api.vercel.app: нет связи']
        delay = [300,900,3600,21600,21600][i]
        assert call(d, t+delay-1) == ['rate_limited']

api = 'api.cloudflareclient.com'
relay = 'edge-client-api.vercel.app'
paths = [f'{api}/{v}/reg' for v in ('v0a4005', 'v0i1909051800', 'v0a2158', 'v0a1922')]
edge = relay + '/v0a4005/reg'
for script, posts, patches, result in (
        ('403,200', paths[:2], [paths[1]], 'ok'),
        ('0,200', [paths[0], edge], [edge], 'ok'),
        ('200,503,200', [paths[0], edge], [paths[0], edge], 'ok'),
        ('400,403,405,410,503', paths + [edge], [],
         f'registration_failed: {api}: 400, 403, 405, 410; {relay}: 503'),
        ('0,-1', [paths[0], edge], [], f'register_outcome_unknown: {api}: нет ответа; {relay}: нет связи'),
        ('200,503,200,403', [paths[0], edge], [paths[0], edge],
         f'registration_failed: {api}: 200, PATCH 503; {relay}: 200, PATCH 403')):
    with router() as tmp:
        d = Path(tmp)
        seen = call(d, 1, TRACE='1', SCRIPT=script)
        assert seen[-1] == result, seen
        assert [v[5:] for v in seen if v.startswith('POST ')] == posts, seen
        assert [v[7:].rsplit('/', 1)[0] for v in seen if v.startswith('enable ')] == patches, seen
        if result == 'ok':
            assert call(d, 2) == ['ok']
            assert 'api=' + patches[-1] + '\n' in (d/'one').read_text()
        elif result.startswith('register_outcome_unknown'):
            # Ответ на POST потерян: продолжать нечего, следующий цикл регистрирует заново.
            assert call(d, 100000) == ['POST', 'enable', 'ok']
        elif patches:
            assert call(d, 2) == ['enable', 'ok']
        else:
            assert not (d/'one.pending').exists()

# 429 on the relay stops this cycle and charges the shared budget. Do not
# discard the receipt for the earlier unacknowledged API POST.
with router() as tmp:
    d = Path(tmp)
    assert call(d, 1, SCRIPT='0,429', RETRY='900') == [
        'POST', 'POST', f'rate_limited: {api}: нет ответа; {relay}: 429']
    assert call(d, 900, 'other') == ['rate_limited']
    # После паузы квитанция без ответа отбрасывается: новый ключ, новый POST.
    assert call(d, 901) == ['POST', 'enable', 'ok']

# The relay candidate gets the same owner check as the direct API candidate.
with router() as tmp:
    d = Path(tmp)
    opts = dict(ACTIVE_ID='relay-id')
    seen = call(d, 1, SCRIPT='200,503,200', **opts)
    assert seen == ['POST', 'enable', 'POST', f'register_outcome_unknown: {api}: 200, PATCH 503; {relay}: 200']
    assert call(d, 500, **opts) == ['register_outcome_unknown']

# Потерянный ответ не запрещает запасной источник, если владелец его разрешил (как в Zapret-Manager:
# Cloudflare, затем генератор santa-atmo.ru). Неполный ответ генератора не публикуется.
with router() as tmp:
    d = Path(tmp)
    folder = d / 'plugins/conf/warpbox'
    folder.mkdir(parents=True, exist_ok=True)
    (folder/'settings.json').write_text('{"registration_policy":{"fallback":"allow_external_key"}}')
    seen = call(d, 1, SCRIPT='0,503')
    assert seen == ['POST', 'POST', 'external',
                    f'register_outcome_unknown: {api}: нет ответа; {relay}: 503; santa-atmo.ru: 200, неполный ответ'], seen
    assert call(d, 100000) == ['POST', 'enable', 'ok']

# Crash between sending the fallback POST and saving its reply. The original
# id survives; even if PATCH fails again, neither POST may be replayed.
with router() as tmp:
    d = Path(tmp)
    p = sp.Popen([binpath, d, d/'one', '0'], text=True, stdout=sp.PIPE,
                 env=dict(UP='1', SCRIPT='200,503', HOLD='POST', HOLD_HOST=relay))
    try:
        assert [p.stdout.readline().strip() for _ in range(3)] == ['POST', 'enable', 'POST']
    finally:
        p.kill(); p.wait()
    assert call(d, 500, SCRIPT='503') == ['enable', f'registration_failed: {api}: PATCH 503']
    assert call(d, 501) == ['enable', 'ok']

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
        if held=='POST':  # убит до ответа: в .pending только ключ, регистрация идёт заново
            assert resumed==['POST','enable','enroll','ok'],resumed
        else:
            assert 'POST' not in resumed and resumed[-1]==('register_outcome_unknown' if held=='enroll' else 'ok'),resumed

print('offline registration: shared lock, path/host failover, rolling budgets, staged resume, kill and 429 on all steps OK')

# Без настройки запас включён: после отказа Cloudflare и зеркала ключ берётся у santa-atmo.ru.
with router() as tmp:
    d = Path(tmp)
    seen = call(d, 1, SCRIPT='0,503', default=True)
    assert seen[:3] == ['POST', 'POST', 'external'], seen
print('PASS WARP default: external key fallback on without settings')

# 2.7.8: 401 «Invalid public key» — ключ уже зарегистрирован прошлым POST без ответа. Новый ключ и тот же адрес,
# а не перебор всех адресов и путей с тем же ключом (на роутере это было десять 401 подряд).
with router() as tmp:
    d = Path(tmp)
    taken = '{"success":false,"errors":[{"code":1001,"message":"Invalid public key"}]}'
    seen = call(d, 1, PLAN='1', SCRIPT='401,200,200', BODY_401=taken)
    assert seen == ['via direct POST', 'via direct POST', 'via direct enable', 'proof direct api.cloudflareclient.com keygen=2', 'ok'], seen
    # Другой 401 — обычный отказ, ключ не меняем.
with router() as tmp:
    d = Path(tmp)
    seen = call(d, 1, PLAN='1', SCRIPT='401,401,401,401,401,401,401,401,401,401,401,401,401,401,401', BODY_401='{"errors":[{"code":10000,"message":"Authentication error"}]}')
    assert not any('keygen=2' in x for x in seen) and seen[-1].startswith('registration_failed'), seen

# 2.7.8: .pending, застрявший на PATCH «enrolling» (ответ потерян, повтора нет), держал туннель в
# register_outcome_unknown навсегда. Свежий ещё ждём, старше часа — бросаем и регистрируем заново.
with router() as tmp:
    d = Path(tmp)
    pending = d / 'one.pending'
    pending.write_text('step=enrolling\n')
    pending.chmod(0o600)
    assert call(d, 1) == ['register_outcome_unknown'], call(d, 1)
    old = time.time() - 3700
    os.utime(pending, (old, old))
    seen = call(d, 1)
    assert seen[-1] == 'ok' and 'POST' in seen, seen
    assert not pending.exists()
print('PASS WARP 2.7.8: new key after 401 Invalid public key, stuck enrolling .pending dropped after an hour')
