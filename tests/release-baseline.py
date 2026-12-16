#!/usr/bin/env python3
"""Build a pinned Linux baseline, record ABI evidence and rehearse a local restore."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
import tempfile

from baseline_pins import RELEASES

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    "wolfssl": "7256bfc89b183a75183806c7debfa203443873b0b4a562e1b80d68e01b45ac57",
    "ngtcp2": "2a34d2484ba17847a5d11965704e9dd0fac4c6d8efc75ffe1ec7de66d8c6b6fb",
}
MAPS = {
    "libsteer.so.*": "build/libsteer.map",
    "libsteer-wolfssl.so.*": "build/wolfssl/libsteer-wolfssl.map",
    "libsteer-ngtcp2.so.*": "build/ngtcp2/libsteer-ngtcp2.map",
    "plugins/net1/lib/libs2p-net.so.1": "build/net1/libs2p-net.map",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inventory(directory):
    return {str(p.relative_to(directory)): dict(size=p.stat().st_size, sha256=sha(p))
            for p in sorted(directory.rglob("*")) if p.is_file()}


def build(out, tmp, log, reference, tag):
    release, crypto, patches = RELEASES[tag]
    os.umask(0o022)
    env = dict(PATH=os.environ["PATH"], LC_ALL="C", TZ="UTC", CC="cc", AR="ar",
               JOBS="4", LIBS="-lpthread -ldl -lm", HOME=str(tmp))
    src = tmp / "source"
    src.mkdir()

    def run(*cmd, cwd=src, **extra):
        print("+", shlex.join(map(str, cmd)), file=log, flush=True)
        result = subprocess.run(cmd, cwd=cwd, env={**env, **extra}, stdout=subprocess.PIPE,
                                stderr=log, text=True)
        print(result.stdout, file=log, flush=True)
        result.check_returncode()
        return result.stdout.strip()

    commit = run("git", "rev-parse", tag + "^{commit}", cwd=ROOT)
    if commit != release:
        raise ValueError(f"{tag} points to {commit}, expected {release}")
    env["SOURCE_DATE_EPOCH"] = run("git", "show", "-s", "--format=%ct", release, cwd=ROOT)
    archive = tmp / "source.tar"
    run("git", "archive", "-o", archive, release, cwd=ROOT)
    with tarfile.open(archive) as tf:
        tf.extractall(src, filter="data")
    sources = {}
    for name, pin in PINS.items():
        if name == "ngtcp2":
            pin += " " + patches
        path = Path(os.environ.get("STEER_" + name.upper(), ROOT / "build" / (name+"-host") / "src")).resolve()
        if (path / (".steer-" + name)).read_text().strip() != pin:
            raise ValueError(f"unexpected {name} source or patch revision")
        env[name.upper() + "_DIR"] = str(path)
        # Capture local modifications even when a fetch marker was left in place.
        sources[name] = dict(pin=pin, tree=hashlib.sha256(
            json.dumps(inventory(path), sort_keys=True).encode()).hexdigest())
    host = Path("/proc/cpuinfo").read_text().split("\n\n")[0]
    (out / "machine.txt").write_text(host + "\n" + Path("/proc/meminfo").read_text().splitlines()[0] + "\n")
    meta = dict(commit=commit, tag=tag, sources=sources, platform=platform.platform(),
                cpu=run("uname", "-m"), flags=env, cc=run("cc", "--version"),
                linker=run("ld", "--version"), libc=run("ldd", "--version"),
                make=run("make", "--version"))
    run("make", "-j2", "REV="+tag, "CFLAGS=-O2 -Wall -Wextra", "all")
    run("sh", "build/build-libs.sh", "build/shared", tag[1:], tag)
    files = tmp / "rollback"
    core, shared = files / "core", files / "shared"
    core.mkdir(parents=True)
    shared.mkdir()
    for name in ("steer", "steerd"):
        shutil.copy2(src / "build" / name, core)
    shutil.copy2(core / "steer", shared)
    shutil.copy2(src / "build/shared/steerd", shared)
    shutil.copy2(src / "VERSION", files)
    evidence = out / "abi"
    evidence.mkdir()
    for item in ("build/net1/abi.lst", "build/net1/exports.lst", "build/wolfssl/crypto.lst"):
        shutil.copy2(src / item, evidence)
    for pattern, version_script in MAPS.items():
        library, = (src / "build/shared").glob(pattern)
        shutil.copy2(library, shared)
        exports = run("nm", "-D", "--defined-only", "--format=posix", library)
        (evidence / (library.name + ".nm")).write_text(exports + "\n")
        actual = {line.split()[0].split("@")[0] for line in exports.splitlines()
                  if line.split()[1] != "A"}
        expected = set(re.findall(r"^\s*([a-zA-Z_]\w*);", (src / version_script).read_text(), re.M))
        if not expected or actual != expected:
            raise ValueError(f"{library.name} ABI mismatch {sorted(actual ^ expected)}")
        shutil.copy2(src / version_script, evidence)
    programs = sorted((src / "build/shared/plugins").glob("*/bin/*"))
    if {p.name for p in programs} != {"hysteria2", "obfs", "proxy", "tgws", "vless", "warpbox", "xsteer"}:
        raise ValueError(f"incomplete plugin inventory {programs}")
    for binary in programs:
        dest = shared / binary.relative_to(src / "build/shared")
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(binary, dest)
    for program in programs:
        name = program.parent.parent.name
        shutil.copytree(src / "plugins" / name, shared / "plugins" / name, dirs_exist_ok=True)
    shutil.copytree(src / "plugins/net1", shared / "plugins/net1")
    meta["files"] = inventory(files)
    meta["abi"] = inventory(evidence)
    bundle = out / "rollback.tar"
    with tarfile.open(bundle, "w", format=tarfile.GNU_FORMAT) as tf:
        for name in meta["files"]:
            info = tf.gettarinfo(str(files / name), arcname=name)
            info.mtime = int(env["SOURCE_DATE_EPOCH"])
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mode = 0o755 if info.mode & 0o111 else 0o644
            with (files / name).open("rb") as f:
                tf.addfile(info, f)
    meta["rollback"] = sha(bundle)
    restored = tmp / "restored"
    with tarfile.open(bundle) as tf:
        tf.extractall(restored, filter="data")
    if inventory(restored) != meta["files"]:
        raise ValueError("restored payload differs")
    libs = {"LD_LIBRARY_PATH": str(restored / "shared")}
    dependencies = {}
    for name in meta["files"]:
        path = restored / name
        if not path.read_bytes().startswith(b"\x7fELF"):
            continue
        dynamic = run("readelf", "-dW", path)
        if "(NEEDED)" not in dynamic:
            continue
        resolved = run("ldd", path, **libs)
        if "not found" in resolved:
            raise ValueError(f"unresolved dependency of {name}")
        for file in re.findall(r"(?:=> |^\s*)(/[^\s]+) \(", resolved, re.M):
            dep = Path(file).resolve()
            if not dep.is_relative_to(restored):
                if dep.name.startswith(("libsteer", "libs2p")):
                    raise ValueError(f"unexpected external dependency {dep}")
                dependencies[str(dep)] = dict(size=dep.stat().st_size, sha256=sha(dep))
    meta["host_libraries"] = dependencies
    for name in ("core/steerd", "core/steer"):
        binary = restored / name
        run("strip", "--strip-unneeded", "-o", tmp / binary.name, binary)
        meta["files"][name]["stripped"] = (tmp / binary.name).stat().st_size
    for profile in ("core", "shared"):
        args = libs if profile == "shared" else {}
        version = json.loads(run(restored / profile / "steer", "version", "--json",
                                 cwd=restored / profile, **args))
        axes = [version[k] for k in ("core", "api", "abi", "crypto")]
        if axes != [tag[1:], "1.7", "1.0", crypto]:
            raise ValueError(version)
        meta[profile] = version
    if reference:
        old = json.loads((reference / "baseline.json").read_text())
        for field in ("commit", "sources", "files", "abi", "rollback", "host_libraries"):
            if old[field] != meta[field]:
                raise ValueError(f"baseline mismatch in {field}")
    (out / "baseline.json").write_text(json.dumps(meta, indent=2, sort_keys=True,
                                                 ensure_ascii=False) + "\n")
    print("verified", meta["rollback"], bundle)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for evidence and local rollback")
    parser.add_argument("--reference", type=Path, help="directory of a previous build to compare")
    parser.add_argument("--tag", choices=RELEASES, default="v2.7.0")
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="steer-a2-") as work, (output / "commands.log").open("w") as log:
        build(output, Path(work), log, args.reference, args.tag)
