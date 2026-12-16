#!/usr/bin/env python3
"""Exercise the actual archived family sources on a clean, pinned host."""
from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

import legacy

GO_COMMIT = '0f5455072bbc69b085cd58b9ba967e45f5e4bd7f'
XRAY = 'e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d'


def run(repo, go, wolf, ng, xray, sing):
    if sha256(xray.read_bytes()).hexdigest() != XRAY:
        raise ValueError('unexpected Xray digest')
    # Reuse the C2 provenance and isolated legacy test suite for all packages.
    families = list(legacy.FAMILIES)
    for family in families:
        legacy.verify(repo, family, False)
    legacy.test(repo, families, wolf)
    with tempfile.TemporaryDirectory(prefix='steer-d4-') as td:
        root = Path(td)
        host = root / 'host'
        host.mkdir()
        legacy.overlay(repo, families, host)
        oracle = root / 'go'
        with tempfile.TemporaryFile() as tmp:
            subprocess.run(['git', '-C', go, 'archive', GO_COMMIT], stdout=tmp, check=True)
            tmp.seek(0)
            with tarfile.open(fileobj=tmp) as archive:
                archive.extractall(oracle, filter='data')
        env = dict(os.environ, XSTEER_GO=str(oracle), WOLFSSL_LIBRARY=str(wolf),
                   NGTCP2_LIBRARY=str(ng), XRAY=str(xray), GOWORK='off')
        subprocess.run(['sh', repo/'tests/d4-overlay.sh'], cwd=host, env=env, check=True)
        subprocess.run([sys.executable, '-B', repo/'experimental/provider/proxy_outbound_test.py',
                        host/'build/pxprobe', sing], check=True)


if __name__ == '__main__':
    run(*(Path(x).resolve(strict=True) for x in sys.argv[1:]))
