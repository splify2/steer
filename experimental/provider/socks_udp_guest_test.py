#!/usr/bin/env python3
"""Run the unchanged private-netns tests inside a disposable Linux kernel."""
import argparse
from pathlib import Path
import tempfile

import linux_test_guest
# Keep the fixture's stdlib extensions available when assembling the initramfs.
import socks_udp_backend_xray_test
import socks_udp_contract_test

INIT = """
if unshare -n sh -ec 'ip link set lo up; exec /usr/bin/python3 -B -S -u /socks_udp_contract_test.py /contract' &&
   unshare -n sh -ec 'ip link set lo up; exec /usr/bin/python3 -B -S -u /socks_udp_backend_xray_test.py /positive /negative /xray'
then echo UDP-PASS
else echo GUEST-FAIL
fi
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kernel', type=Path)
    parser.add_argument('xray', type=Path, help='verified static Linux x86_64 release')
    for key in ('contract', 'positive', 'negative'):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='steer-udp-') as td:
        archive = linux_test_guest.initramfs(
            Path(td), INIT, ('socks_udp_backend_xray_test', 'socks_udp_contract_test',
                             'hy2_adapter_test', 'hy2_tcp_client_test', 'hy2_udp_client_test'),
            {'contract': args.contract, 'positive': args.positive, 'negative': args.negative},
            static={'xray': args.xray})
        linux_test_guest.boot(args.kernel, archive, 'UDP-PASS')


if __name__ == '__main__':
    main()
