"""Compile an actual WARP helper snapshot without applying it or running a daemon."""
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

build = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as tmp:
    t = Path(tmp)
    sp.run(['sh', 'tests/plugroot.sh', t/'plugins', build], check=True)
    adapter = t/'plugins/recheck/bin/adapter'
    adapter.write_text("#!/bin/sh\nprintf '%s\\n' '{\"ok\":true}'\n")
    adapter.chmod(0o755)
    helper = t/'plugins/warpbox/bin/warpbox'
    helper.unlink()
    helper.symlink_to(build/'warpcontrol')
    env = dict(os.environ, STEER_PLUGINS_ROOT=str(t/'plugins'), STEER_PLUGIN_SEED=str(t/'none'),
               STEER_PLUGINS_ETC=str(t/'etc'), STEER_CTL_ENABLED='0', STEER_PLATFORM='openwrt')
    (t/'state').mkdir()
    (t/'etc').mkdir()
    spec = t/'spec.yaml'
    # ReCheck is deliberately first in spec order, but last in the route plan.
    spec.write_text('''version: 2
outputs:
  recheck: {kind: recheck}
  finka: {kind: interface, device: awg0, on_fail: drop}
  another: {kind: interface, device: tun0, on_fail: drop}
  cf: {kind: warp, count: 2, over: finka}
  live: {kind: group, pick: order, members: [finka, another]}
  loop: {kind: group, pick: order, members: [cf, live]}
rules: []
''')
    args = ['--spec', spec, '--state-dir', t/'state']
    sp.run([build/'steerd', 'apply-plan', *args, '--nftc', '0'], check=True, stdout=sp.DEVNULL, env=env, timeout=10)
    conf = json.loads(sp.check_output([build/'steerd', 'warp-scan', 'cf', *args], env=env, timeout=10))['output']
    rows = conf['registration_paths']
    assert [r['name'] for r in rows] == ['finka', 'another', 'live', 'recheck'], rows
    assert conf['registration_direct_mark'] == 0
    assert rows[0]['mark'] == int(conf['members'][0]['sock_mark'], 0)
    assert all(r['table'] > 0 and not r['queue'] for r in rows[:-1])
    assert rows[-1]['queue'] > 0 and rows[-1]['mark'] & 0x1000 and not rows[-1]['table']
print('PASS WARP registration config: actual underlay marks, group filtering and ReCheck queue bit')
