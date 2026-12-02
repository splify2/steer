#!/usr/bin/env python3
"""Rootless regression: a paced UDP relay makes a 1 s CUBIC upload drain >20 s."""
import collections
import re
import select
import socket
import subprocess
import sys
import time


def main(client, server):
    with (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as ingress,
          socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as egress,
          subprocess.Popen([server, '--port', '0', '--idle', '10'],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as peer):
        bench = None
        try:
            if not select.select([peer.stdout], [], [], 5)[0]:
                raise RuntimeError('qcserver did not start')
            listening = peer.stdout.readline()
            port = int(listening.split()[1])
            ingress.bind(('127.0.0.1', 0))
            egress.connect(('127.0.0.1', port))
            bench = subprocess.Popen([client, '127.0.0.1', str(ingress.getsockname()[1]), '1', 'cubic'],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            deadline = time.monotonic() + 65
            queue = collections.deque()
            next_tx = 0.0
            client_addr = None
            while bench.poll() is None or queue:
                now = time.monotonic()
                if now >= deadline:
                    raise RuntimeError('paced QUIC exceeded the test deadline')
                if queue and now >= next_tx:
                    packet = queue.popleft()
                    egress.send(packet)
                    next_tx = now + len(packet) / 256_000
                timeout = min(0.05, max(0, next_tx - now)) if queue else 0.05
                ready, _, _ = select.select([ingress, egress], [], [], timeout)
                if ingress in ready:
                    packet, client_addr = ingress.recvfrom(65536)
                    queue.append(packet)
                if egress in ready:
                    ingress.sendto(egress.recv(65536), client_addr)
            client_out, client_err = bench.communicate(timeout=5)
            server_out, server_err = peer.communicate(timeout=15)
            print(client_out + client_err + server_out + server_err, end='')
            queued = re.search(r'^client queued=(\d+) .* replied=1$', client_out, re.M)
            received = re.search(r'^total bytes=(\d+) ', server_out, re.M)
            drain = re.search(r'drain_ms=(\d+)', client_err)
            if (bench.returncode or peer.returncode or not queued or not received
                    or queued[1] != received[1] or not drain or int(drain[1]) <= 20_000):
                raise RuntimeError('expected complete delivery and a reply after the old 20 s deadline')
            print('qcbench slow drain: PASS')
        finally:
            for child in (bench, peer):
                if child and child.poll() is None:
                    child.kill()
                    child.wait()


if __name__ == '__main__':
    main(*sys.argv[1:])
