"""Offline matrix: the linked HTTPS / handshake fixtures never open sockets."""
import base64
import json
import os
import re
from pathlib import Path
import subprocess as sp
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
api, relay = 'api.cloudflareclient.com', 'edge-client-api.vercel.app'
paths = [f'{api}/{v}/reg' for v in ('v0a4005', 'v0i1909051800', 'v0a2158', 'v0a1922')]
edge = f'{relay}/v0a4005/reg'


def run(d, up=1, **opts):
    # С 2.7.7 santa-atmo.ru по умолчанию включён; эти стенды о путях Cloudflare — без него.
    own = Path(d)/'plugins/conf/warpbox/settings.json'
    if not own.exists():
        own.parent.mkdir(parents=True, exist_ok=True)
        own.write_text('{"registration_policy":{"fallback":"local_key_only"}}')
    p = sp.run([binary, d, d/'one', opts.pop('MQ', '0')],
               env=dict(os.environ, PLAN=opts.pop('PLAN', '1'), UP=str(up), TRACE='1', **opts),
               text=True, capture_output=True, timeout=5)
    assert p.returncode in (0, 1), p
    assert 'secret-fixture' not in p.stderr and 'relay-token' not in p.stderr
    return p.stdout.splitlines(), p.stderr.splitlines()


def posts(lines):
    return [s.replace(' POST ', ' ') for s in lines if ' POST ' in s]


def logs(*parts):
    return [f'steer-warpbox: регистрация: путь {via}, адрес {host} — {outcome}' for via, host, outcome in parts]


# Все обычные пути недоступны. После рукопожатия первая точка не видит
# API, вторая даёт HTTP 405 на GET. POST использует исходный локальный ключ.
miss = '-1,-1,-1,-1,-1,-1,'
# Выбор профиля проходит через настоящий загрузчик, сеть и AWG заменены стендом.
errors = []
for file, builtin, expected in [
    (None, None, 'встроенный'), (None, True, 'встроенный'), (None, False, None),
    ('own', None, 'из файла bootstrap.reg'), ('own', False, 'из файла bootstrap.reg'),
    ('broken', None, None), ('public', None, None), ('link', None, None),
    ('suffix', None, None), ('unpadded', None, None), ('tail_bits', None, None),
]:
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        if builtin is not None:
            folder = d / 'plugins/conf/warpbox'
            folder.mkdir(parents=True, exist_ok=True)
            (folder/'settings.json').write_text(json.dumps({'registration_policy': {'builtin_bootstrap': builtin}}))
        path = d/'bootstrap.reg'
        if file == 'link':
            path.symlink_to('absent')
        elif file:
            key = base64.b64encode(bytes([7]) * 32).decode()
            peer = base64.b64encode(bytes([8]) * 32).decode()
            if file == 'suffix':
                key += 'x'
            elif file == 'unpadded':
                peer = peer[:-1]
            elif file == 'tail_bits':
                peer = peer[:-2] + 'h='  # вместо g=, те же 32 байта и ненулевые биты заполнения
            path.write_text('priv=bad\n' if file == 'broken' else f'priv={key}\npeer_pub={peer}\nv4=192.0.2.9\n')
            path.chmod(0o644 if file == 'public' else 0o600)
        lines, journal = run(d, TUNNEL='1', SCRIPT=miss + '-1,405,200,200', OWN='1' if file else '0')
        profiles = [line for line in journal if 'загрузочный профиль' in line]
        assert not re.search(r'[A-Za-z0-9+/]{43}=', '\n'.join(journal))
        if expected:
            if lines[-1] != 'ok' or profiles != [f'steer-warpbox: регистрация: загрузочный профиль {expected}']:
                errors.append((file, builtin, profiles, lines[-1]))
            assert 'priv=' + base64.b64encode(bytes([1]) * 32).decode() + '\n' in (d/'one').read_text()
        elif profiles or any('bootstrap' in s for s in lines) or not lines[-1].startswith('registration_failed'):
            errors.append((file, builtin, profiles, lines[-1]))
        if not file:
            assert not path.exists()
assert not errors, errors

with tempfile.TemporaryDirectory() as tmp:
    lines, journal = run(Path(tmp), TUNNEL='1', SCRIPT=miss + '405,200,200', BUSY_BOOT='1')
    assert lines[-1].startswith('registration_failed') and not any('bootstrap' in s for s in lines)
    assert not any('загрузочный профиль' in line for line in journal)

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, TUNNEL='1', SCRIPT=miss + '-1,405,200,200')
    assert lines[-8:] == [f'via bootstrap GET {paths[0]}', 'down', f'via bootstrap GET {paths[0]}',
                          f'via bootstrap POST {paths[0]}', f'via bootstrap enable {paths[0]}/long-test-id-1234567',
                          'down', f'proof bootstrap {api} keygen=1', 'ok'], lines
    assert lines.count('down') == 2 and 'via=bootstrap\n' in (d/'one').read_text()

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, TUNNEL='1', SCRIPT=miss + '405,200,429', RETRY='900')
    assert lines[-2] == 'down' and lines[-1].startswith('rate_limited'), lines
    # Отключение после POST сохраняет квитанцию. При включении нужен только PATCH.
    pending = d/'one.pending'
    receipt = pending.read_bytes()
    settings = d/'plugins/conf/warpbox/settings.json'
    settings.parent.mkdir(parents=True, exist_ok=True)
    settings.write_text('{"registration_policy":{"builtin_bootstrap":false}}')
    lines, _ = run(d, 901, TUNNEL='1', SCRIPT='405,200')
    assert lines == ['registration_failed'] and pending.read_bytes() == receipt, lines
    settings.unlink()
    lines, _ = run(d, 902, TUNNEL='1', SCRIPT='405,200')
    assert not posts(lines) and lines[-3:] == ['down', f'proof bootstrap {api} keygen=0', 'ok'], lines
    assert not pending.exists()

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, TUNNEL='1', SCRIPT=miss + '-1,-1')
    assert lines.count('down') == 2 and lines[-1].startswith('registration_failed'), lines
    assert not (d/'one.pending').exists()

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    folder = d / 'plugins/conf/warpbox'
    folder.mkdir(parents=True, exist_ok=True)
    (folder/'settings.json').write_text('{"registration_policy":{"fallback":"allow_external_key"}}')
    lines, _ = run(d, TUNNEL='1', SCRIPT=miss + '-1,-1,403')
    assert lines[-3:-1] == ['down', 'via direct external santa-atmo.ru/warp/warp.php'], lines

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, TUNNEL='1', CANCEL_GET='1', SCRIPT=miss + '405')
    assert lines[-2] == 'down' and lines[-1].startswith('cancelled_by_owner'), lines
    assert not (d/'one.pending').exists()

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, SCRIPT='-1,200,200,200,200', REJECT='direct')
    assert posts(lines) == [f'via direct {paths[0]}', f'via direct {edge}', f'via finka {paths[0]}'], lines
    assert lines[-4:] == [f'via finka POST {paths[0]}', 'via finka enable ' + paths[0] + '/long-test-id-1234567',
                          f'proof finka {api} keygen=2', 'ok'], lines
    assert journal == logs(('напрямую', api, 'таймаут'), ('напрямую', relay, 'ключ не принят'),
                           ('finka', api, 'ok')), journal
    data = (d/'one').read_text()
    assert f'api={paths[0]}\n' in data and 'via=finka\n' in data and 'verified=1\n' in data
    assert not (d/'one.pending').exists()
    assert run(d, 2)[0] == ['ok']

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, PLAN='preferred', SCRIPT='403,403,403,403,503,-1,503,200,200,200', MQ='1')
    assert posts(lines) == [*(f'via finka {p}' for p in paths + [edge]),
                            f'via direct {paths[0]}', f'via direct {edge}', f'via recheck {paths[0]}'], lines
    assert any(line.startswith('via recheck enroll ') for line in lines), lines
    assert lines[-2:] == [f'proof recheck {api} keygen=1', 'ok']
    assert journal[-1] == logs(('recheck', api, 'ok'))[0] and len(journal) == len(posts(lines))

# После 429 сохраняем общий запрет даже при успехе реле в том же цикле.
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, SCRIPT='429,200,200', RETRY='900')
    assert posts(lines) == [f'via direct {paths[0]}', f'via direct {edge}'], lines
    assert lines[-2:] == [f'proof direct {relay} keygen=1', 'ok'], lines
    assert journal == logs(('напрямую', api, 'HTTP 429'), ('напрямую', relay, 'ok'))
    (d/'one').rename(d/'saved')
    assert run(d, 900)[0] == ['rate_limited']
    assert run(d, 901)[0][-1] == 'ok'

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, SCRIPT='200,200,429,429', REJECT='all', RETRY='900', RELAY_RETRY='120')
    assert posts(lines) == [f'via direct {p}' for p in paths[:2] + [edge]], lines
    assert lines[-1].startswith('rate_limited: ')
    assert journal == logs(('напрямую', api, 'ключ не принят'), ('напрямую', api, 'HTTP 429'),
                           ('напрямую', relay, 'HTTP 429')), journal
    assert not (d/'one').exists() and not (d/'one.pending').exists()
    assert run(d, 900)[0] == ['rate_limited']

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    # 429 считается по адресу выхода: другое подключение снова пробует API, ReCheck (тот же WAN) — только реле.
    lines, _ = run(d, SCRIPT='429,-1,200,200')
    assert posts(lines) == [f'via direct {paths[0]}', f'via direct {edge}', f'via finka {paths[0]}'], lines
    assert lines[-2:] == [f'proof finka {api} keygen=1', 'ok']
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, SCRIPT='429,-1,-1,-1,200,200')
    assert posts(lines) == [f'via direct {paths[0]}', f'via direct {edge}', f'via finka {paths[0]}',
                            f'via finka {edge}', f'via recheck {edge}'], lines
    assert lines[-2:] == [f'proof recheck {relay} keygen=1', 'ok']
# После 429 на всех путях остаётся загрузочный туннель: у него другой адрес выхода.
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, SCRIPT='429,-1,-1,-1,-1,405,200,200', TUNNEL='1')
    assert lines[-3:] == ['down', f'proof bootstrap {api} keygen=1', 'ok'], lines
    assert run(d, 2)[0] == ['ok']

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    # Current profile without a trustworthy proof (old-format scout or bootstrap cache).
    (d/'one').write_text('priv=legacy\npeer_pub=legacy-peer\nv4=10.0.0.4\n')
    lines, journal = run(d, RECHECK_CACHE='1', REJECT='legacy')
    assert lines[0] == 'proof legacy none keygen=0' and lines[-1] == 'ok', lines
    assert 'priv=legacy\n' not in (d/'one').read_text()
    assert journal == logs(('напрямую', api, 'ok'))

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    p = sp.Popen([binary, d, d/'one', '0'], text=True, stdout=sp.PIPE,
                 env=dict(os.environ, UP='1', PLAN='preferred', HOLD='proof'))
    try:
        assert [p.stdout.readline().strip() for _ in range(3)] == [
            'via finka POST', 'via finka enable', f'proof finka {api} keygen=1']
        assert (d/'one.pending').exists() and not (d/'one').exists()
    finally:
        p.kill()
        p.wait(timeout=5)
    lines, journal = run(d, 2)
    assert lines == [f'proof finka {api} keygen=0', 'ok'], lines
    assert journal == logs(('finka', api, 'ok'))

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, SCRIPT='0,200,200,-1,-1,-1,-1', REJECT='all')
    assert lines[-1].startswith('register_outcome_unknown:'), lines
    assert not (d/'one').exists()
    assert 'relay-token' not in (d/'one.pending').read_text()  # only an ambiguity receipt remains
    # Продолжать нечего: следующий цикл регистрирует заново новым ключом (как Zapret-Manager).
    again, journal = run(d, 121)
    assert posts(again)[:1] == [f'via direct {paths[0]}'] and again[-1] == 'ok', again
    assert any('остался без ответа' in s for s in journal), journal

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, SCRIPT='200,200,-1,-1,-1,200,200,200', MQ='1')
    assert posts(lines) == [f'via direct {paths[0]}', f'via direct {paths[1]}',
                            f'via direct {edge}', f'via finka {paths[0]}'], lines
    assert lines[-2:] == [f'proof finka {api} keygen=2', 'ok'], lines
    assert journal[0] == logs(('напрямую', api, 'таймаут'))[0]

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, journal = run(d, REJECT='all')
    assert len(posts(lines)) == 15 and len(journal) == 15
    assert lines[-1].startswith('key_not_accepted:'), lines
    assert not (d/'one').exists() and not (d/'one.pending').exists()


# Доказательство относится к ключу конкретного транспорта.
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    assert run(d)[0][-1] == 'ok'
    for up, mq in [(121, '1'), (241, '0')]:
        lines, _ = run(d, up, MQ=mq)
        assert not posts(lines) and ' enroll ' in lines[0], lines
        assert lines[1:] == [f'proof direct {api} keygen=0', 'ok'], lines
        assert run(d, up + 1, MQ=mq)[0] == ['ok']
# Флаг verified нельзя получать усечением строки. Не трогаем повреждённый профиль.
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    accepted = []
    for tail in ('verified=10', 'verified=1\x00x', 'peer_pub=' + 'x' * 48, 'verified=0\nverified=1'):
        data = 'priv=legacy\npeer_pub=peer\nv4=10.0.0.4\n' + tail + '\n'
        (d/'one').write_text(data)
        if run(d)[0] != ['io_error']:
            accepted.append(tail)
        assert (d/'one').read_text() == data
    assert not accepted, accepted

with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    lines, _ = run(d, LATE_PROOF='1')
    assert lines[-1].split(':')[0] == 'job_deadline', lines
    assert (d/'one.pending').exists() and not (d/'one').exists()
    with (d/'one.pending').open('rb') as previous:
        lines, _ = run(d, 121, LATE_PROOF='1')
        assert lines[-1] == 'job_deadline'
        assert os.fstat(previous.fileno()).st_ino == (d/'one.pending').stat().st_ino, 'лишняя запись .pending'
    ledger = d/'warp-registration/ledger'
    with ledger.open('rb') as previous:
        assert run(d, 122)[0] == [f'proof direct {api} keygen=0', 'ok']
        assert os.fstat(previous.fileno()).st_ino == ledger.stat().st_ino, 'лишняя запись бюджета при проверке'

# Возобновление после срока задания не получает квитанции на создание.
# При отказе PATCH или пробы новое устройство внутри этого вызова не создаём.
for failure in ('enable', 'proof'):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        assert run(d, SLOT='cf.2', LATE_PROOF='1')[0][-1].startswith('job_deadline:')
        receipt = d/'one.pending'
        if failure == 'enable':
            receipt.write_text(receipt.read_text().replace('step=\n', 'step=enable\n'))
            opts = dict(SCRIPT='503')
        else:
            opts = dict(REJECT='all')
        lines, _ = run(d, 2, SLOT='cf.2', **opts)
        assert not posts(lines) and not (d/'one').exists(), (failure, lines)
        if failure == 'enable':
            assert lines[-1].startswith('registration_failed:') and receipt.exists(), lines
            assert run(d, 3, SLOT='cf.2')[0][-1] == 'ok'
        else:
            assert lines[-1] == 'key_not_accepted' and not receipt.exists(), lines
            assert run(d, 121, SLOT='cf.2')[0] == ['rate_limited']

# Разведка со старым профилем не получила ответа. Общий лимит не дал
# заменить профиль. После восстановления сети сработал прежний ключ.
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    assert run(d)[0][-1] == 'ok'
    legacy = 'priv=old\npeer_pub=peer\nv4=10.0.0.9\napi=edge-client-api.vercel.app/v0a4005/reg\n'
    (d/'one').write_text(legacy)
    assert run(d, 2, RECHECK_CACHE='1', REJECT='all')[0][-1] == 'rate_limited'
    assert (d/'one').exists() and (d/'one').read_text() == legacy
    assert run(d, 3, RECHECK_CACHE='1')[0] == [f'proof legacy {relay} keygen=0', 'ok']
    assert 'verified=1\n' in (d/'one').read_text()

# Задание протухло ещё до допуска. Квитанцию слота расходовать нельзя.
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    assert run(d, SLOT='cf.2', EXPIRED='1')[0] == ['job_deadline']
    lines, _ = run(d, 2, SLOT='cf.2')
    assert lines[-1] == 'ok' and len(posts(lines)) == 1, lines

# Определённый ответ PATCH допускает повтор смены транспорта с тем же ключом.
errors = []
for initial, new in [('0', '1'), ('1', '0')]:
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        assert run(d, MQ=initial)[0][-1] == 'ok'
        before = (d/'one').read_bytes()
        for up in (121, 122):
            lines, _ = run(d, up, MQ=new, SCRIPT='503')
            if len(lines) != 2 or ' enroll ' not in lines[0]:
                errors.append((initial, up, lines))
            assert (d/'one').read_bytes() == before and not posts(lines)
        lines, _ = run(d, 123, MQ=new)
        if ' enroll ' not in lines[0] or lines[1:] != [f'proof direct {api} keygen=0', 'ok']:
            errors.append((initial, lines))
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        assert run(d, MQ=initial)[0][-1] == 'ok'
        assert run(d, 121, MQ=new, SCRIPT='0')[0][-1].startswith('register_outcome_unknown')
        assert run(d, 122, MQ=new)[0] == ['register_outcome_unknown']
assert not errors, errors

# Пока ждали рукопожатия, ключ занял живой член. Не публикуем его для разведки.
errors = []
for legacy in (False, True):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        if legacy:
            (d/'one').write_text('priv=old\npeer_pub=peer\nv4=10.0.0.9\n')
        lines, _ = run(d, RECHECK_CACHE='1', ACTIVE_DURING_PROOF='1')
        if not lines[-1].startswith('register_outcome_unknown'):
            errors.append((legacy, lines))
            continue
        assert 'proof ' in lines[-2]
        assert not (d/'one').exists() or 'verified=1' not in (d/'one').read_text()
        lines, _ = run(d, 2, RECHECK_CACHE='1')
        assert not posts(lines) and lines[-1] == 'ok'
assert not errors, errors

# После успешного PATCH старый verified относится к прежнему транспорту.
# При возврате к AWG нужно сначала вернуть ключ у провайдера.
errors = []
for failure in (dict(LATE_PROOF='1'), dict(REJECT='all')):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        assert run(d)[0][-1] == 'ok'
        lines, _ = run(d, 121, MQ='1', RECHECK_CACHE='1', **failure)
        assert ' enroll ' in lines[0] and 'proof ' in lines[1] and lines[-1] != 'ok', lines
        lines, _ = run(d, 122, RECHECK_CACHE='1')
        if ' enroll ' not in lines[0] or lines[1:] != [f'proof direct {api} keygen=0', 'ok']:
            errors.append((failure, lines))
        else:
            assert not (d/'one.pending').exists() and 'mq_priv=\n' in (d/'one').read_text()
assert not errors, errors

# Успех HTTP с неполным ответом не даёт права включать устройство или повторять POST в этом цикле.
invalid = []
for key, value in (('id', 'null'), ('id', '""'), ('v4', 'null'), ('v4', '"не адрес"'), ('public_key', 'null')):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        response = ('{"id":"device","token":"secret-fixture","config":{"peers":[{"public_key":"aa"}],'
                    '"interface":{"addresses":{"v4":"10.0.0.3"}}}}')
        old = dict(id='"device"', v4='"10.0.0.3"', public_key='"aa"')[key]
        lines, _ = run(d, POST_BODY=response.replace(old, value))
        if len(lines) != 2 or not lines[-1].startswith('register_outcome_unknown'):
            invalid.append((key, value, lines))
        else:
            # Ключ без ответа провайдера не продолжить: следующий цикл — новый ключ, новый POST.
            again, _ = run(d, 121)
            assert posts(again) and again[-1] == 'ok', again
assert not invalid, invalid

# Подключение, через которое шла регистрация, удалили из спеки (на роутере: .rotate.pending с
# via=loc_9elh2c). Раньше такой .pending навсегда давал registration_failed без единого запроса.
for step, expect in (('', [f'proof direct {api} keygen=0', 'ok']),
                     ('enable', [f'via direct enable {paths[3]}/x1', f'proof direct {api} keygen=0', 'ok'])):
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        key = base64.b64encode(bytes([1]) * 32).decode()
        pub = base64.b64encode(bytes([2]) * 32).decode()
        (d/'one.pending').write_text(
            f'id=x1\ntoken=secret-fixture\npriv={key}\npub={pub}\npeer_pub=aa\nv4=10.0.0.2\nv6=\nclient_id=\n'
            f'api={paths[3]}\nvia=loc_9elh2c\nverified=\nuncertain=\nstep={step}\nmq_priv=\nmq_peer=\nmq_ep4=\nmq_ep6=\n')
        (d/'one.pending').chmod(0o600)
        lines, journal = run(d, SLOT='warp.1')
        assert lines == expect, (step, lines)
        assert any('loc_9elh2c' in s and 'больше нет' in s for s in journal), journal
        assert 'via=direct\n' in (d/'one').read_text() and not (d/'one.pending').exists()

print('PASS WARP registration: marked paths, API order, verification, rejected cache, resume and shared 429')
