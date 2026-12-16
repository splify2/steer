"""Исходник v2: независимый golden, затем два круга через настоящий CLI."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


binary = Path(sys.argv[1]).resolve()
fixtures = Path(__file__).with_name('spec-source')
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    env = dict(os.environ, STEER_PLUGINS_ROOT=tmp + '/plugins',
               STEER_PLUGINS_ETC=tmp + '/etc', STEER_ERR_JSON='1')

    def run(command, path, *, data=None, error=None):
        p = subprocess.run([binary, *command.split(), '--spec', path], cwd=root,
                           env=env, input=data, capture_output=True)
        if error:
            assert p.returncode == 2 and not p.stdout, (command, p)
            diag = json.loads(p.stderr.splitlines()[-1])
            assert diag['code'] == error, diag
        else:
            assert p.returncode == 0, (command, p.stderr)
        return p.stdout

    def source(path, **kw):
        return run('spec source --json', path, **kw)

    # Эталон написан вручную, не получен из convert. Сравнение сериализаций
    # различает true/1, порядок ключей объектов и отсутствие явного поля.
    golden = (fixtures / 'golden.json').read_bytes()
    expected = json.dumps(json.loads(golden))
    for name, body in [('input.yaml', (fixtures / 'block.yaml').read_bytes()), ('spec.json', golden)]:
        (root / name).write_bytes(body)
        text = source(name)
        assert json.dumps(json.loads(text)) == expected, text
        assert (root / name).read_bytes() == body
        (root / 'spec.yaml').write_bytes(text)
        assert source('spec.yaml') == text == source('-', data=body)
        for command in ('spec convert', 'spec convert --json'):
            assert run(command, name) == run(command, 'spec.yaml'), command
        assert run('spec source', name) == text

    # Целиком потоковый YAML; JSON-числа не проходят через float/long.
    flow = br'{version: 2, outputs: {x: {kind: warp, extra: [+0003, -.5, 1., 1e-80, 98765432109876543210987, "1e-80", "a\u0085b\u2028c\u007f"]}}}'
    text = source('-', data=flow)
    assert json.loads(text)['outputs']['x']['extra'] == [
        3, -.5, 1., 1e-80, 98765432109876543210987, '1e-80', 'a\u0085b\u2028c\u007f']
    assert source('-', data=text) == text

    # Без кавычек, но именно как текст эти скаляры использует разбор v2.
    refs = b'version: 2\noutputs: {007: {kind: block}}\nlists: {TRUE: {domains_file: 001}}\nrules: [{to: [TRUE], out: 007, name: 123}]'
    (root / 'refs.yaml').write_bytes(refs)
    text = source('refs.yaml')
    assert json.loads(text)['rules'] == [{'to': ['TRUE'], 'out': '007', 'name': 123}]
    assert json.loads(text)['lists']['TRUE']['domains_file'] == '001'
    (root / 'spec.yaml').write_bytes(text)
    assert source('spec.yaml') == text
    assert run('spec convert', 'refs.yaml') == run('spec convert', 'spec.yaml')

    # Установленный вид: тип пути знает схема плагина, свободный ключ разрешён.
    plug = root / 'plugins' / 'editor'
    plug.mkdir(parents=True)
    (plug / 'plugin.json').write_text(json.dumps({
        'schema': 1, 'id': 'editor', 'version': '1.0.0', 'name': 'editor',
        'arch': 'all', 'compat': {'steer-api': '^1.0'},
        'steer': {'kinds': [{'name': 'editorpath', 'keys': 'keys.json'}]},
    }))
    (plug / 'keys.json').write_text(json.dumps({
        'type': 'object', 'additionalProperties': True, 'properties': {
            'file': {'type': 'string', 'x-path': 'etc'},
            'mode': {'type': 'string', 'default': 'auto'},
        },
    }))
    (root / 'plugin.yaml').write_text('version: 2\noutputs: {p: {kind: editorpath, file: 001, extra: 7}}')
    text = source('plugin.yaml')
    assert json.loads(text)['outputs']['p'] == {'kind': 'editorpath', 'file': '001', 'extra': 7}
    (root / 'spec.yaml').write_bytes(text)
    assert source('spec.yaml') == text
    assert run('spec convert --json', 'plugin.yaml') == run('spec convert --json', 'spec.yaml')

    for body, error in [('{"schema":1}', 'spec.source_needs_v2'), ('version: 3', 'spec.version_unsupported'),
                        ('version: "2"', 'spec.version_unsupported'), ('version: 2\nbogus: 1', 'spec.unknown_key'),
                        ('version: 2\nrules: [{to: all, out: missing}]', 'spec.rule_output_missing'),
                        ('version: 2\nversion: 2', 'yaml.duplicate_key'), ('version: &v 2', 'yaml.anchor'),
                        ('version: *v', 'yaml.alias')]:
        source('-', data=body.encode(), error=error)

print('spec-source: golden, round-trip исходника и модели, отказы — OK')
