#!/usr/bin/env python3
"""Cut the store writer at each persistence boundary and cold-start a new host."""
import copy
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile

from prototype_store_fault_test import store_preload
from prototype_test import control, core, free_port, listener, roundtrip, socks_flow
from socks_loopback_test import connect, greeting, request, response, server


def interrupted_apply(path, document):
    body = json.dumps(document).encode()
    with socket.socket(socket.AF_UNIX) as ctl:
        ctl.settimeout(5)
        ctl.connect(str(path))
        ctl.sendall(f"APPLY 1 {len(body)}\n".encode() + body)
        try:
            assert ctl.recv(1) == b"", "acknowledgement before durable commit"
        except ConnectionResetError:
            pass


def verify_boot(binary, run, state, revision, document, target):
    # The control socket is volatile. The state directory and writer lock are
    # reused; the dead host's socket is never removed by its replacement.
    run.mkdir(mode=0o700)
    # A conflict at bootstrap must leave the saved document usable. Use
    # a valid fallback source with a different port to catch silent fallback.
    saved = (state / "config.json").read_bytes()
    config = run / "fallback.json"
    fallback = copy.deepcopy(document)
    port = document["listeners"][0]["listen"]["port"]
    with socket.socket() as occupied:
        occupied.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        occupied.bind(("127.0.0.1", port))
        occupied.listen()
        fallback["listeners"][0]["listen"]["port"] = free_port()
        config.write_text(json.dumps(fallback))
        result = subprocess.run([binary, "--config", config, "--control", run / "core.sock",
                                 "--state-dir", state], timeout=8, capture_output=True)
        assert result.returncode == 1 and not result.stdout, (result.returncode, result.stdout, result.stderr)
        assert (state / "config.json").read_bytes() == saved and not (run / "core.sock").exists()
    with core(binary, run, "invalid source", state_directory=state, expected_revision=revision) as path:
        reply, saved = control(path, "GET")
        assert reply == 200 and saved["revision"] == revision and saved["document"] == document
        assert not saved["durability_uncertain"]
        assert control(path, "STATUS")[1]["revision"] == revision
        assert control(path, "APPLY", document, revision + 1)[0] == 409
        if document["routing"]["default"] == "block":
            with connect(port) as sock:
                greeting(sock)
                sock.sendall(request(target))
                assert response(sock) == 2
        else:
            with socks_flow(port, target) as sock:
                roundtrip(sock, b"old-revision-after-crash")
        # No stale lock, transaction or half-published revision survives.
        next_doc = copy.deepcopy(document)
        next_doc["listeners"][0]["label"] = "post-recovery"
        code, result = control(path, "APPLY", next_doc, revision)
        assert code == 200 and result["revision"] == revision + 1
        assert json.loads((state / "config.json").read_bytes())["revision"] == revision + 1


def exercise(binary, preload, phase):
    old = {"prototype": "steer-linux-v1", "listeners": [listener("crash", free_port())],
           "routing": {"default": "direct", "rules": []}}
    new = copy.deepcopy(old)
    new["routing"]["default"] = "block"
    with tempfile.TemporaryDirectory(prefix="steer-crash-") as directory, server() as target:
        root = Path(directory)
        state, armed = root / "state", root / "armed"
        state.mkdir(mode=0o700)
        env = {"LD_PRELOAD": preload, "STEER_TEST_STORE_CUT": phase,
               "STEER_TEST_STORE_ARMED": str(armed), "STEER_TEST_FAIL_STORE_PATH": str(state)}
        with core(binary, root, old, state_directory=state, extra_env=env, expected_exit=86) as path:
            assert control(path, "GET")[1]["revision"] == 1
            previous = (state / "config.json").read_bytes()
            armed.touch()
            interrupted_apply(path, new)
        visible = phase in ("renamed", "synced")
        assert bool(list(state.glob(".config.tmp.*"))) == (not visible)
        current = json.loads((state / "config.json").read_bytes())
        assert current["revision"] == (2 if visible else 1)
        if phase == "renamed":
            # A process crash leaves the renamed file visible. Model the other
            # possible disk image before directory sync using the saved bytes.
            alternate = root / "prior-image"
            shutil.copytree(state, alternate)
            (alternate / "config.json").write_bytes(previous)
            verify_boot(binary, root / "prior-run", alternate, 1, old, target)
        verify_boot(binary, root / "run", state, 2 if visible else 1, new if visible else old, target)
        print(f"PASS store cut {phase}, visible revision {current['revision']}")


if __name__ == "__main__":
    binary, shim = sys.argv[1:]
    preload = store_preload(binary, shim)
    for boundary in ("written", "prepared", "renamed", "synced"):
        exercise(binary, preload, boundary)
