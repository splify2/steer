#!/usr/bin/env python3
"""Durable named VLESS: same document, new trust. Only run in the private fixture namespace."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import stat
import subprocess
import tempfile
import threading
import time

from named_tls_xray_test import Tap, certs, server, xray
from named_vless_capacity_test import finish, metrics, no_slot, soft_nofile
from named_vless_verified_test import FLAG, UUID, Target, config, transfer
from prototype_hy2_outbound_test import closed_status, peer_echo_sockets
from prototype_store_fault_test import store_preload
from prototype_test import control, core
from prototype_vless_outbound_test import connect_via


def replace(path, contents):
    tmp = path.with_suffix('.next')
    tmp.write_bytes(contents)
    tmp.replace(path)


def record(store, doc, rev):
    assert {p.name for p in store.iterdir()} == {'config.json', '.writer.lock'}
    assert (store/'.writer.lock').read_bytes() == b''
    path = store/'config.json'
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    raw = path.read_bytes()
    assert json.loads(raw) == {'revision': rev, 'format': 'steer-spec-v3', 'document': doc}
    assert UUID.encode() not in raw and b'BEGIN CERTIFICATE' not in raw
    return raw


def view(ctl, doc, rev, uncertain=False):
    code, got = control(ctl, 'GET')
    assert code == 200 and got['document'] == doc and got['revision'] == rev
    assert got['persistence'] and got['durability_uncertain'] == uncertain
    pid, st = closed_status(ctl)
    assert st['runtimeReady'] and st['revision'] == st['generation'] == rev
    assert st['persistence'] and st['durability_uncertain'] == uncertain
    assert st['tcpClientLimit'] == 4 and st['capabilities']['spec_v3_profile'] == 'named-vless-verified-tls-v1'
    return pid


def settled(ctl, rev, clients, gens, fd=None):
    end = time.monotonic() + 4
    while True:
        pid, st = closed_status(ctl)
        assert st['revision'] == rev
        if (st['activeClients'], st['retainedGenerations']) == (clients, gens):
            snapshot = metrics(pid)['fd']
            if fd is None or fd == snapshot:
                return snapshot
        assert time.monotonic() < end, (st, fd)
        time.sleep(.015)


def rotation(binary, root, doc, via, env, live, target, tap, a, b):
    store = root/'state'; store.mkdir(mode=0o700)
    dest = target.server_address[1]
    ca_a, ca_b = [(root/side/'good.pem').read_bytes() for side in ('a', 'b')]
    assert ca_a != ca_b and a[1] != b[1]
    wire = json.dumps(doc, separators=(',', ':'))  # same serializer as APPLY
    def host(rev):
        # No usable seed after bootstrap: only the record can have supplied the doc.
        return core(binary, root, wire if rev == 1 else 'invalid seed', state_directory=store,
                    expected_revision=rev, extra_env=env, extra_args=[FLAG])
    def denied():
        count, calls = target.accepted, len(tap.flights)
        with connect_via(via, dest, expected=1)[0]: pass
        assert len(tap.flights) == calls+1 and tap.flights[-1][:1] == b'\x16'
        assert target.accepted == count
    def refused_start(flags, directory=store):
        ctl = root/'refused'; seed = root/'seed'; seed.write_text(wire)
        cmd = [binary, '--config', seed, '--control', ctl, '--state-dir', directory, *flags]
        p = subprocess.run(cmd, env=dict(os.environ, **env), capture_output=True, timeout=5)
        assert p.returncode == 1 and not p.stdout and not ctl.exists(), p.returncode
    replace(live, ca_a); tap.port = a[0]
    with soft_nofile(128), host(1) as ctl, contextlib.ExitStack() as flows:
        pid = view(ctl, doc, 1); first = record(store, doc, 1); idle = settled(ctl, 1, 0, 1)
        def admit(seq):
            s, _ = connect_via(via, dest); flows.enter_context(s); transfer(s, target, seq); return s
        old = admit(1)
        origin = peer_echo_sockets(a[1], dest); assert len(origin) == 1
        # Same numeric TCP endpoint/SNI. The transparent relay changes only NEW TCP accepts.
        tap.port = b[0]; replace(live, ca_b); denied()
        assert control(ctl, 'VALIDATE', doc)[0] == 200
        denied()  # VALIDATE didn't publish B
        transfer(old, target, 2)
        for bad in ((root/'b/leaf.pem').read_bytes(), b'not a CA\n'):
            replace(live, bad)
            assert control(ctl, 'VALIDATE', doc)[0] == control(ctl, 'APPLY', doc, 1)[0] == 422
            assert record(store, doc, 1) == first and view(ctl, doc, 1) == pid
        tap.port = a[0]  # BAD file still on disk: a fresh CONNECT must use the previous A snapshot
        rollback = admit(11); finish(rollback); settled(ctl, 1, 1, 1)
        tap.port = b[0]; replace(live, ca_b)
        assert control(ctl, 'APPLY', doc, 0)[0] == 409 and record(store, doc, 1) == first
        transfer(old, target, 3)
        code, result = control(ctl, 'APPLY', doc, 1)
        assert code == 200 and result['applied'] and result['persistence'] and result['revision'] == 2
        second = record(store, doc, 2); assert view(ctl, doc, 2) == pid
        new = [admit(n) for n in (4, 5, 6)]
        settled(ctl, 2, 4, 2); no_slot(via)
        assert control(ctl, 'APPLY', doc, 2)[0] == 503 and record(store, doc, 2) == second
        assert peer_echo_sockets(a[1], dest) == origin and len(peer_echo_sockets(b[1], dest)) == 3
        assert not peer_echo_sockets(pid, dest); transfer(old, target, 7); finish(old, *new[1:])
        settled(ctl, 2, 1, 1)
        # Structurally valid but unrelated issuer: VALIDATE/APPLY cannot probe the remote chain.
        replace(live, (root/'b/wrong.pem').read_bytes())
        assert control(ctl, 'VALIDATE', doc)[0] == control(ctl, 'APPLY', doc, 2)[0] == 200
        denied(); transfer(new[0], target, 8); finish(new[0]); settled(ctl, 3, 0, 1, idle)
        third = record(store, doc, 3); assert view(ctl, doc, 3) == pid
    # Old store never wins over an invalid current CA, nor may seed repair the record.
    replace(live, b'broken'); refused_start([FLAG]); assert record(store, doc, 3) == third
    replace(live, ca_a); refused_start([])  # stored TLS document isn't a grant
    corrupt = root/'corrupt-state'; corrupt.mkdir(mode=0o700)
    bad_record = corrupt/'config.json'; bad_record.write_bytes(b'{invalid'); bad_record.chmod(0o600)
    refused_start([FLAG], corrupt)  # healthy CA and seed must NOT repair a bad committed record
    assert bad_record.read_bytes() == b'{invalid'
    for seq, trusted, other, material in ((9, a, b, ca_a), (10, b, a, ca_b)):
        replace(live, material)
        with host(3) as ctl:
            pid = view(ctl, doc, 3); tap.port = other[0]; denied(); tap.port = trusted[0]
            with connect_via(via, dest)[0] as s:
                transfer(s, target, seq)
                assert len(peer_echo_sockets(trusted[1], dest)) == 1 and not peer_echo_sockets(pid, dest)
                finish(s)
            settled(ctl, 3, 0, 1); assert record(store, doc, 3) == third
    assert len(target.proofs) == 11 and target.accepted == 7
    print(json.dumps(dict(gate='xray-rotation', revisions=[1, 2, 3], restart_revisions=[3, 3],
                          restart_trust=['A', 'B'], refs_only=True, local_rollback=[422, 422], stale=409,
                          third_generation=503, foreign_issuer_apply=200, rejected_connects=5,
                          exact_round_trips=len(target.proofs), target_accepts=target.accepted, idle_and_final_fd=idle)))


def writer_phases(binary, shim, root, doc, env):
    store = root/'fault-state'; store.mkdir(mode=0o700)
    file_fail, dir_fail = root/'fail-file', root/'fail-dir'
    fault = dict(env, LD_PRELOAD=store_preload(binary, shim), STEER_TEST_FAIL_FILE_SYNC=str(file_fail),
                 STEER_TEST_FAIL_DIRECTORY_SYNC=str(dir_fail), STEER_TEST_FAIL_STORE_PATH=str(store))
    with core(binary, root, doc, state_directory=store, extra_env=fault, extra_args=[FLAG]) as ctl:
        before = record(store, doc, 1); file_fail.touch()
        code, resp = control(ctl, 'APPLY', doc, 1); file_fail.unlink()
        assert code == 503 and not resp.get('applied') and not resp['durability_uncertain']
        assert record(store, doc, 1) == before; view(ctl, doc, 1); settled(ctl, 1, 0, 1)
        dir_fail.touch(); code, resp = control(ctl, 'APPLY', doc, 1); dir_fail.unlink()
        assert code == 503 and resp['applied'] and resp['revision'] == 2 and resp['durability_uncertain']
        record(store, doc, 2); view(ctl, doc, 2, uncertain=True)
    with core(binary, root, 'invalid seed', state_directory=store, expected_revision=2,
              extra_env=env, extra_args=[FLAG]) as ctl:
        view(ctl, doc, 2)
    print(json.dumps(dict(gate='writer', pre_rename=[503, 1], renamed_unsynced=[503, 2],
                          durability_uncertain=True, recovered=2)))


def expired_prepare(probe, root, doc, env):
    store = root/'late-state'; store.mkdir(mode=0o700)
    seed = root/'seed'; seed.write_text(json.dumps(doc)); ctl = root/'late.sock'; arm = root/'arm'
    with contextlib.ExitStack() as stack:
        parent, child = socket.socketpair(); stack.enter_context(parent); stack.enter_context(child)
        parent.settimeout(8); fd = str(child.fileno())
        injected = dict(os.environ, **env, STEER_TEST_TLS_READ_PATH=env['LAB_CA_A'],
                        STEER_TEST_TLS_READ_ARM=str(arm), STEER_TEST_TLS_READ_NOTIFY=fd, STEER_TEST_TLS_READ_RELEASE=fd)
        proc = subprocess.Popen([probe, '--config', seed, '--control', ctl, FLAG, '--state-dir', store],
                                pass_fds=(child.fileno(),), env=injected, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        child.close()
        try:
            assert select.select([proc.stdout], [], [], 5)[0] and proc.stdout.readline().startswith(b'READY ')
            before = record(store, doc, 1); arm.write_text('1')
            with socket.socket(socket.AF_UNIX) as pending:
                body = json.dumps(doc).encode(); pending.settimeout(8); pending.connect(str(ctl))
                pending.sendall(f'APPLY 1 {len(body)}\n'.encode() + body)
                assert parent.recv(1) == b'1'  # inside actual CA read on the config worker
                assert control(ctl, 'APPLY', doc, 1)[0] == 503
                assert pending.recv(1) == b''  # real control deadline, no prepared result yet
            view(ctl, doc, 1); parent.sendall(b'R')
            until = time.monotonic() + 4
            while True:
                code = control(ctl, 'VALIDATE', doc)[0]
                if code == 200: break
                assert code == 503 and time.monotonic() < until; time.sleep(.02)
            assert record(store, doc, 1) == before; view(ctl, doc, 1)
            assert control(ctl, 'APPLY', doc, 1)[0] == 200; record(store, doc, 2)
            proc.terminate(); out, err = proc.communicate(timeout=6)
            assert proc.returncode == 0 and not out and not err
        finally:
            if proc.poll() is None: proc.kill(); proc.communicate(timeout=3)
    print(json.dumps(dict(gate='expired-prepare', concurrent_apply=503, late_publish=False, retry_revision=2)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('core', 'probe', 'store-shim', 'xray'): parser.add_argument('--'+arg, required=True)
    args = parser.parse_args()
    if not __debug__ or socket.if_nameindex() != [(1, 'lo')]: parser.error('requires assertions and isolated loopback')
    with tempfile.TemporaryDirectory() as tmp, server(Target) as target, server(Tap) as tap, contextlib.ExitStack() as stack:
        root = Path(tmp); target.proofs, target.accepted, target.lock = [], 0, threading.Lock()
        tap.flights = []; live = root/'active.pem'
        peers = []
        for side in ('a', 'b'):
            d = root/side; d.mkdir(); certs(d, 'a.test')  # SAME SNI, independent keys and CAs
            peers.append(stack.enter_context(xray(args.xray, d, target.server_address[1], True)))
        doc, via = config(tap.server_address[1]); env = dict(STEER_TEST_UUID=UUID, LAB_CA_A=str(live))
        rotation(args.core, root, doc, via, env, live, target, tap, *peers)
        writer_phases(args.core, args.store_shim, root, doc, env)
        expired_prepare(args.probe, root, doc, env)


if __name__ == '__main__': main()
