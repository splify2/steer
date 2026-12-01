"""Sparse Full v3 direct TCP workload. Run via direct_tcp_sparse_test.sh.

Each JSON line is one fixed-work sample, not a pass/fail performance budget.
Indices are zero-based dial order (sequential accepts, no slot recycling).
"""
import argparse
import asyncio
import hashlib
import json
import os
import socket
import struct
import tempfile
import time
from pathlib import Path

import direct_tcp_budget_test as budget

# One write in each direction; 1024 application bytes for the whole exchange.
FRAME = 512
MARK = struct.Struct("!II")


def frame(i, seq):
    return MARK.pack(i, seq) * (FRAME // MARK.size)


class SparseEcho:
    def __init__(self, n):
        self.n = n
        self.live = set()
        self.errors = []

    async def serve(self, reader, writer):
        index = None
        try:
            while True:
                data = await reader.readexactly(FRAME)
                i, seq = MARK.unpack_from(data)
                if index is None:
                    assert seq == 0 and i < self.n and i not in self.live, (i, seq)
                    self.live.add(i)
                    index = i
                assert i == index and data == frame(index, seq), ("bad request", index, i, seq)
                writer.write(data)
                await writer.drain()
        except asyncio.IncompleteReadError as e:
            if e.partial:
                self.errors.append(("partial frame", index, len(e.partial)))
        except Exception as e:
            self.errors.append(repr(e))
        finally:
            if index is not None:
                self.live.remove(index)
            writer.close()


async def exchange(peer, i, seq):
    reader, writer = peer
    data = frame(i, seq)
    writer.write(data)
    await writer.drain()
    assert await reader.readexactly(FRAME) == data, ("bad echo", i, seq)


async def check_all(peers, echo, seq):
    await asyncio.gather(*(exchange(p, i, seq) for i, p in enumerate(peers)))
    assert not echo.errors and echo.live == set(range(echo.n)), (echo.errors, len(echo.live))


def cpu_ticks(pid):
    # /proc/PID/stat aggregates all threads of the core. Skip pid and (comm),
    # which may contain blanks or ')'. Fields 14/15 exclude child processes.
    fields = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()
    return int(fields[11]), int(fields[12])


async def fill(peers, echo, port):
    for i in range(echo.n):
        peers.append(await budget.dial(i, port))
    await check_all(peers, echo, 0)


async def traffic(peers, indices, total, first_seq):
    # At most one outstanding request per selected peer; no tasks for idle peers.
    async def stream(i):
        for seq in range(first_seq, first_seq + total // len(indices)):
            await exchange(peers[i], i, seq)

    await asyncio.gather(*(stream(i) for i in indices))


async def measure(pid, peers, indices, exchanges):
    await asyncio.wait_for(traffic(peers, indices, 16, 1), 10)  # untimed warmup
    before_u, before_s = cpu_ticks(pid)
    start = time.monotonic_ns()
    await asyncio.wait_for(traffic(peers, indices, exchanges, 17), 180)
    elapsed = time.monotonic_ns() - start
    after_u, after_s = cpu_ticks(pid)
    user, system = after_u - before_u, after_s - before_s
    hz = os.sysconf("SC_CLK_TCK")
    return dict(active_indices=indices, idle=len(peers)-len(indices), exchanges=exchanges, frame_bytes=FRAME,
                request_bytes=exchanges*FRAME, echo_bytes=exchanges*FRAME,
                wall_ms=elapsed/1e6, core_user_ticks=user, core_system_ticks=system,
                clk_tck=hz, core_cpu_ms=(user+system)*1000/hz)


def check_cohort(ctl, n):
    code, st = budget.control(ctl, "STATUS")
    assert code == 200 and st["persistence"] and st["tcpClientLimit"] == st["activeClients"] == n, st


async def run(binary, n, exchanges):
    doc = budget.original(*budget.PORTS)
    doc["routing"] = {"default": "direct", "rules": []}
    doc["secrets"] = {"identity": {"source": "env", "kind": "uuid", "name": "STEER_TEST_UUID"}}
    doc["inbounds"]["direct"].update(plugin="vless:bundle", flow=["stream"],
                                     options={"principal_id": "test", "uuid": {"secret": "identity"}})
    echo = SparseEcho(n)
    peers, samples = [], []
    with tempfile.TemporaryDirectory() as tmp:
        state = Path(tmp) / "state"
        state.mkdir(mode=0o700)
        async with await asyncio.start_server(echo.serve, "127.0.0.1", 0, limit=8192) as server:
            port = server.sockets[0].getsockname()[1]
            with budget.core(binary, tmp, doc, state_directory=state,
                             extra_args=["--direct-tcp-clients", str(n)]) as ctl:
                # core() launches the foreground binary directly, our only child.
                pid, = map(int, Path("/proc/self/task/1/children").read_text().split())
                try:
                    await asyncio.wait_for(fill(peers, echo, port), 90)
                    check_cohort(ctl, n)
                    for indices in ([0], [n-1], [0, n//3, 2*n//3, n-1]):
                        samples.append(await measure(pid, peers, indices, exchanges))
                        # Outside the sample: check every idle connection and don't
                        # accumulate its idle time across independent scenarios.
                        await asyncio.wait_for(check_all(peers, echo, 0xffffffff), 15)
                        check_cohort(ctl, n)
                finally:
                    for _, writer in peers:
                        writer.close()
                    await asyncio.wait_for(asyncio.gather(*(w.wait_closed() for _, w in peers)), 10)
    return samples


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--n", type=int, choices=(100, 1000), nargs="+", default=[100, 1000])
    parser.add_argument("--repeat", type=int, default=3, help="paired runs per N (default 3)")
    parser.add_argument("--exchanges", type=int, default=8192,
                        help="total timed request/echo pairs per sample, divisible by four (default 8192)")
    args = parser.parse_args()
    if args.repeat < 1 or not 0 < args.exchanges < 2**32 - 17 or args.exchanges % 4:
        parser.error("need positive repeat and a positive multiple of four exchanges fitting the frame sequence")
    if not __debug__ or os.getpid() != 1 or os.getuid() != 65534 or socket.if_nameindex() != [(1, "lo")]:
        parser.error("requires the isolated, unoptimized Python launcher direct_tcp_sparse_test.sh")

    builds = [(name, path, hashlib.sha256(path.read_bytes()).hexdigest())
              for name, path in (("baseline", args.baseline), ("candidate", args.candidate))]
    for n in args.n:
        for rep in range(1, args.repeat + 1):
            # Serial fresh processes; alternate which binary runs first in each pair.
            for name, binary, digest in (builds if rep % 2 else builds[::-1]):
                for sample in asyncio.run(run(binary, n, args.exchanges)):
                    print(json.dumps(dict(profile=name, sha256=digest, n=n, repeat=rep,
                                          affinity=sorted(os.sched_getaffinity(0)), **sample)), flush=True)


if __name__ == "__main__":
    main()
