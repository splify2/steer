"""Revisioned LAN routing for the paired v3 host. Selectors stay in the private seed."""
import json
import os
import re
import socket
import subprocess
import tempfile

import bundle
from lan_profile import decode, encode, require
import pair_v27


def publish(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)
    bundle.syncdir(path.parent)


class Rules:
    def __init__(self, state, root, inventory):
        self.file = state/'lan-routing.json'
        self.spec = root/'policy/spec.json'
        self.ctl = root/'lan.sock'
        self.seed = decode(self.spec.read_bytes())
        self.digest = inventory['lan']
        self.revision = 1
        self.document = {'version': 3, 'routing': {'rules': [
            dict(id=i, name=r['name'], action='route', enabled=r.get('enabled', True), outbound=r['out'])
            for i, r in enumerate(self.seed['rules'])]}}
        if os.path.lexists(self.file):
            raw, _ = pair_v27.private_copy(state, self.file.name, 131072)
            saved = decode(raw)
            require(saved['seed'] == self.digest and type(saved['revision']) is int
                    and 1 < saved['revision'] <= 2**53-1, 'wrong LAN revision')
            self.spec.write_bytes(self.lower(saved['document']))
            self.revision, self.document = saved['revision'], saved['document']

    def lower(self, doc):
        require(type(doc) is dict and doc.keys() == {'version', 'routing'}
                and type(doc['version']) is int and doc['version'] == 3 and
                type(doc['routing']) is dict and doc['routing'].keys() == {'rules'}, 'expected LAN v3')
        items, original = doc['routing']['rules'], self.seed['rules']
        require(type(items) is list and len(items) == len(original), 'wrong rule count')
        ordered, seen = [], set()
        for item in items:
            require(type(item) is dict and item.keys() == {'id','name','enabled','action','outbound'},
                    'invalid LAN rule')
            i = item['id']
            require(type(i) is int and 0 <= i < len(original) and i not in seen and
                    item['name'] == original[i]['name'] and item['action'] == 'route' and
                    type(item['enabled']) is bool and type(item['outbound']) is str and
                    item['outbound'] in self.seed['outputs'], 'unknown LAN rule or output')
            seen.add(i)
            ordered.append(dict(original[i], enabled=item['enabled'], out=item['outbound']))
        # Preserve the order of the output map (manual and tag-based groups).
        return (json.dumps(dict(self.seed, rules=ordered), separators=(',', ':'))+'\n').encode()

    def apply(self, data):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as ctl:
            ctl.settimeout(15)
            ctl.connect(str(self.ctl))
            ctl.sendall(b'apply %d\n' % len(data) + data)
            ctl.shutdown(socket.SHUT_WR)
            with ctl.makefile('rb') as reply:
                result = decode(reply.readline(1048576))
        require(result.get('code') == 0 and result.get('applied') is True and
                result.get('saved') is True, 'LAN apply failed')

    def request(self, stream, check):
        header = stream.readline(80)
        if header == b'GET\n':
            return 200, dict(revision=self.revision, document=self.document, outputs=list(self.seed['outputs']))
        match = re.fullmatch(rb'(VALIDATE|APPLY) (\d{1,16}) (\d{1,5})\n', header)
        require(match and 0 < int(match[3]) <= 65536, 'invalid LAN request')
        if int(match[2]) != self.revision or self.revision >= 2**53-1:
            return 409, {'error': {'code': 'stale_lan_revision'}}
        data = stream.read(int(match[3]))
        require(len(data) == int(match[3]), 'incomplete request')
        doc = decode(data)
        spec = self.lower(doc)
        check(spec)
        if match[1] == b'APPLY':
            previous = self.spec.read_bytes()
            try:
                self.apply(spec)
            except (ValueError, OSError):
                try:
                    self.apply(previous)
                except (ValueError, OSError) as exc:
                    raise RuntimeError('LAN rollback unconfirmed') from exc
                raise
            revision = self.revision + 1
            try:
                publish(self.file, encode(dict(seed=self.digest, revision=revision, document=doc)))
            except OSError as exc:
                # The rename may have completed. Re-read on a supervised restart.
                raise RuntimeError('uncertain LAN commit') from exc
            self.revision, self.document = revision, doc
        return 200, {'revision': self.revision, 'valid': True}

    def poll(self, listener, core, env):
        def check(data):
            with tempfile.NamedTemporaryFile(dir=self.spec.parent, suffix='.json') as temp:
                temp.write(data)
                temp.flush()
                pair_v27.dry_run(core, self.spec.parent, temp.name, env)
        try:
            conn, _ = listener.accept()
        except BlockingIOError:
            return
        with conn:
            conn.settimeout(2)
            with conn.makefile('rb') as stream:
                try:
                    code, response = self.request(stream, check)
                except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
                    code, response = 422, {'error': {'code': 'invalid_lan_change'}}
            body = encode(response)
            prefix = b'OK ' if code == 200 else b'ERR %d ' % code
            try:
                conn.sendall(prefix + b'%d\n' % len(body) + body)
            except OSError:
                pass  # The client must GET before retrying an ambiguous commit.
