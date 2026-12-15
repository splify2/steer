#!/usr/bin/env python3
"""Compare the read-only IR with released legacy conversion, including path origins."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

cli, adapter = (Path(arg).resolve() for arg in sys.argv[1:])
samples = Path(__file__).resolve().parent / "spec-source"


def invoke(*args):
    return subprocess.run(args, cwd=work, capture_output=True, timeout=20,
                          env=dict(os.environ, STEER_ERR_JSON="1",
                                   STEER_PLUGINS_ROOT=str(work / "plugins"),
                                   STEER_PLUGINS_ETC=str(work / "etc")))


def compare(path):
    before = path.read_bytes()
    old = invoke(cli, "spec", "convert", "--json", "--spec", path)
    new = invoke(adapter, path)
    assert old.returncode == new.returncode == 0, (old.stderr, new.stderr)
    doc, *views = new.stdout.decode().splitlines()
    assert doc.encode() + b"\n" == old.stdout
    assert path.read_bytes() == before
    summary = json.loads(new.stderr)
    assert summary["syntax_valid"] and summary["topology_valid"]
    assert not summary["runtime_ready"] and len(summary["diagnostics"]) == 1
    assert summary["diagnostics"][0]["code"] == "capability_unavailable"
    assert b"private-name" not in new.stderr and str(work).encode() not in new.stderr
    return json.loads(doc), views


with tempfile.TemporaryDirectory(prefix="legacy-plan-") as directory:
    work = Path(directory)
    sub = work / "config"
    sub.mkdir()
    path = sub / "input.yaml"
    path.write_text('''{"schema":2,"lan_devices":["rndis0"],"outputs":{
        "direct":{"kind":"direct"},"vpn":{"kind":"interface","device":"wg0","on_fail":"direct"}},
        "channels":[{"name":"a","match":{"prefixes_file":"private-name.lst"},"out":"vpn"}]}''')
    doc, views = compare(path)
    assert views == ["node direct direct", "node vpn interface", "rule 0 vpn 1 a"]
    assert doc["lists"]["a"]["prefixes_file"] == [str(work / "private-name.lst")]
    assert doc["lan"]["devices"] == ["rndis0"] and doc["outputs"]["vpn"]["on_fail"] == "direct"

    path.write_bytes((samples / "block.yaml").read_bytes())
    doc, views = compare(path)
    assert Path(doc["lists"]["local"]["domains_file"][0]) == sub / "lists/local.dom"
    assert doc["rules"][0]["resolve"] == "realip"
    assert views[-2:] == ["rule 0 drop 1 002", "rule 1 drop 0 rule-2"]

    path.write_text("""version: 2
outputs:
  a: {kind: interface, device: wg0, on_fail: direct, ipv6: off}
  b: {kind: interface, device: wg1}
  pair: {kind: group, members: [b, a], pick: manual, default: b}
  deny: {kind: block}
  hop: {kind: warp, over: a}
rules:
  - {name: first, out: pair, to: all}
  - {name: second, out: deny, to: all, enabled: false}
""")
    doc, views = compare(path)
    assert views == ["node a interface", "node b interface", "node pair group", "node deny block",
                     "node hop warp", "member 2 1", "member 2 0", "over 4 0",
                     "rule 0 pair 1 first", "rule 1 deny 0 second"]
    assert doc["outputs"]["pair"]["default"] == "b" and doc["outputs"]["a"]["ipv6"] == "off"

    path.write_text("""version: 2
outputs:
  group: {kind: group, members: [b], members_tags: [mobile]}
  a: {kind: interface, device: wg0, tags: [mobile]}
  b: {kind: interface, device: wg1, tags: [mobile]}
""")
    doc, views = compare(path)
    assert views[-2:] == ["member 0 2", "member 0 1"]
    assert doc["outputs"]["group"]["members"] == ["b"]

    for bad in ['{"version":2,"schema":1}', "version: 3\n",
                "version: 2\noutputs: {a: {kind: awg, over: nope}}\n"]:
        path.write_text(bad)
        old = invoke(cli, "spec", "convert", "--json", "--spec", path)
        new = invoke(adapter, path)
        assert old.returncode and new.returncode == 65 and not new.stdout
        expected = json.loads(old.stderr.splitlines()[-1])
        assert expected["code"] == new.stderr.decode().strip(), (expected, new.stderr)

    result = invoke(adapter)
    assert result.returncode == 0, result.stderr
    diag = json.loads(result.stdout)["diagnostics"]
    assert {d["path"] for d in diag if d["code"] == "dangling_reference"} == {"$.rules[0]", "$.rules[1]"}
    assert any(d["code"] == "dependency_cycle" for d in diag)
    assert list(sub.iterdir()) == [path]

print("PASS legacy portable plan: v1/v2 canonical bytes, paths, groups, over, selectors, order, errors and no activation")
