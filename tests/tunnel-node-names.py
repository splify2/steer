"""Проверка реальных помощников из раскладки libs, без TUN и сетевых проб."""
import base64
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import quote


def check(root, loader, tmp, plugin, protocol, url):
    binary = root / 'plugins' / plugin / 'bin' / plugin
    sub, conf = tmp / 'sub', tmp / 'conf.json'
    # Именно форма поставщика: фрагмент из 136 ASCII-байт внутри base64-подписки.
    fragment = ('%F0%9F%87%B5%F0%9F%87%B1%20%F0%9F%93%B1%20%E2%AD%90%EF%B8%8F%20%E2%9C%A8'
                '%20%D0%9C%D0%BE%D0%B1%D0%B8%D0%BB%D1%8C%D0%BD%D1%8B%D0%B9%20%231')
    sub.write_bytes(base64.b64encode(f'{url.format(i=1)}#{fragment}\n'.encode('ascii')))
    listing = subprocess.check_output([*loader, binary, plugin + '-nodes', sub], timeout=5)
    nodes = json.loads(listing)['nodes']
    assert [n['name'] for n in nodes] == ['🇵🇱 📱 ⭐️ ✨ Мобильный #1'], nodes

    names = ['LTE', 'Мобильный', '2', 'LTE']
    sub.write_text(''.join(f'{url.format(i=i + 1)}#{quote(n)}\n' for i, n in enumerate(names)))
    missing = ['lte', 'Нет "узла"']
    keys = dict(subscription=str(sub), nodes=[2, 'LTE', 0, '2', *missing], only_name=['мобил', 'lte'])

    def run(cmd, rc):
        conf.write_text(json.dumps({'output': {'name': 'out', 'kind': 'tunnel:' + protocol, 'keys': keys}}))
        result = subprocess.run([*loader, binary, cmd, 'out', '--conf', conf], capture_output=True,
                                text=True, timeout=5)
        assert result.returncode == rc, (cmd, result.returncode, result.stdout, result.stderr)
        return result

    data = json.loads(run(plugin + '-nodes', 0).stdout)
    assert data['chosen'] == [2, 0, 3] and data['node'] == -1, data
    assert data['missing_names'] == missing, data
    assert [n['index'] for n in data['nodes'] if n.get('excluded')] == [2], data
    # Поменялся порядок подписки; имя привязывается к новым номерам.
    lines = sub.read_text().splitlines()
    sub.write_text('\n'.join(lines[1:] + lines[:1]) + '\n')
    keys['nodes'] = 'LTE'
    data = json.loads(run(plugin + '-nodes', 0).stdout)
    assert data['chosen'] == [2, 3] and 'missing_names' not in data, data
    keys['nodes'] = missing
    data = json.loads(run(plugin + '-probe', 1).stdout)
    assert 'выбранных узлов нет в подписке' in data['error'] and data['missing_names'] == missing, data
    msg = run(plugin, 1).stderr
    assert 'выбранных узлов нет в подписке' in msg and json.loads(msg.split('не найдены имена в nodes: ')[1].splitlines()[0]) == missing, msg
    keys.update(nodes=['Мобильный', *missing], exclude_name='МОБИЛ')
    data = json.loads(run(plugin + '-probe', 1).stdout)
    assert 'only_name' in data['error'] and data['missing_names'] == missing, data
    assert 'все 1 узлов-кандидатов исключены' in run(plugin, 1).stderr
    long_name = '🇫🇮 📱 ⭐️ ✨ Мобильный узел Финляндия #1'
    beyond = 'x' * 125 + '📱'
    names = [long_name, beyond]
    sub.write_text(''.join(f'{url.format(i=i + 1)}#{quote(n)}\n' for i, n in enumerate(names)))
    keys = dict(subscription=str(sub), nodes=[long_name, 'x' * 125])
    data = json.loads(run(plugin + '-nodes', 0).stdout)
    assert [n['name'] for n in data['nodes']] == keys['nodes'] and data['chosen'] == [0, 1], data
    print(f'{plugin}: выбор по именам, фильтры, список, проба и отказ подъёма — ok')


with tempfile.TemporaryDirectory() as work:
    for plugin, proto, url in [('vless', 'vless', 'vless://11111111-1111-4111-8111-111111111111@192.0.2.{i}:443?security=tls&sni=a.test'),
                               ('hysteria2', 'hysteria2', 'hysteria2://p@192.0.2.{i}:443/?sni=a.test'),
                               ('proxy', 'trojan', 'trojan://p@192.0.2.{i}:443?security=tls&sni=a.test')]:
        check(Path(sys.argv[1]), sys.argv[2:], Path(work), plugin, proto, url)
