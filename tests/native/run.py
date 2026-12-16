#!/usr/bin/env python3
"""Run the staged §9 tests. Never install, sign, register or reset anything."""
import argparse
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import platform
import plistlib
import re
import subprocess
import sys
import time

ANDROID_EXE = "/data/local/tmp/steer-android-channel-test"
EXTENSION = "com.apple.developer.networking.networkextension"
WINDOWS = ("IOCP IPv4 endpoints:", "IOCP IPv6 endpoints:", "IOCP: 16 TCP streams,",
           "service: 3 pre-start exits without binding,")
ANDROID = ("Android: 32 concurrent grants,", "Android channel: 64 revoke/protect races,")
IOS = ("packet flow: 64 full-duplex batches", "packet flow: 256 sleep/wake cycles,")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*args, timeout=90):
    # Output can include provisioning data or device logs. Never echo it.
    result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    require(result.returncode == 0, f"{Path(args[0]).name} exited with {result.returncode}")
    return result.stdout


def verify_results(output, expected):
    lines = output.decode(errors="replace").splitlines()
    require(not any(line.startswith("FAIL") for line in lines), "failure in device log")
    for marker in expected:
        require(sum(line.startswith("PASS " + marker) for line in lines) == 1,
                f"expected one PASS for {marker}")


def check_digest(expected, actual):
    require(re.fullmatch("[0-9a-fA-F]{64}", expected) and expected.lower() == actual,
            "SHA-256 mismatch")
    print("SHA-256", actual, flush=True)


def windows(args):
    require(platform.system() == "Windows" and platform.machine().lower() in ("amd64", "x86_64"),
            "requires Windows x64")
    exe = args.exe.resolve(strict=True)
    require(exe.suffix.lower() == ".exe", "expected an EXE")
    check_digest(args.sha256, hashlib.sha256(exe.read_bytes()).hexdigest())
    print("Windows", platform.version())
    for cycle in range(1, 101):
        try:
            verify_results(command(str(exe)), WINDOWS)
        except (ValueError, OSError, subprocess.TimeoutExpired) as exc:
            raise ValueError(f"IOCP cycle {cycle} failed ({type(exc).__name__})") from exc
    print("PASS Windows IOCP and service callbacks x100")


def android(args):
    adb = ("adb", "-s", args.serial, "shell")
    for prop in ("ro.build.version.sdk", "ro.product.cpu.abi"):
        value = command(*adb, "getprop", prop).decode().strip()
        require(re.fullmatch(r"[a-zA-Z0-9_.-]+", value), "missing Android property")
        print(prop, value)
    digest = command(*adb, "sha256sum", ANDROID_EXE).decode().split()
    require(len(digest) == 2 and digest[1] == ANDROID_EXE, "missing Android test executable")
    check_digest(args.sha256, digest[0])
    verify_results(command(*adb, ANDROID_EXE), ANDROID)
    print("PASS Android channel")
    if args.instrument:
        require(re.fullmatch(r"[A-Za-z0-9_.]+/[A-Za-z0-9_.]+", args.instrument),
                "expected test.package/runner.Class")
        output = command(*adb, "am", "instrument", "-w", args.instrument, timeout=600)
        lines = output.decode(errors="replace").splitlines()
        require(any(re.fullmatch(r"OK \([1-9][0-9]* tests?\)", line) for line in lines)
                and not any("FAIL" in line or "INSTRUMENTATION_ABORTED" in line for line in lines),
                "instrumentation did not report success")
        print("PASS Android instrumentation")


def check_extension(info, signed, profile, parent, device):
    require(info.get("NSExtension", {}).get("NSExtensionPointIdentifier")
            == "com.apple.networkextension.packet-tunnel", "not a packet tunnel")
    bundle = info["CFBundleIdentifier"]
    require(bundle.startswith(parent + "."), "unexpected extension bundle")
    allowed = profile["Entitlements"]
    for values in (signed, allowed):
        modes = values.get(EXTENSION)
        require(isinstance(modes, list) and "packet-tunnel-provider" in modes,
                "packet-tunnel-provider missing")
    team = signed["com.apple.developer.team-identifier"]
    require(team in profile["TeamIdentifier"] and allowed["com.apple.developer.team-identifier"] == team,
            "profile team mismatch")
    ident = signed["application-identifier"]
    require(ident == allowed["application-identifier"]
            and any(ident == prefix + "." + bundle for prefix in profile["ApplicationIdentifierPrefix"]),
            "profile must explicitly match the extension")
    require(profile["ExpirationDate"] > datetime.now(timezone.utc).replace(tzinfo=None) and device in profile["ProvisionedDevices"],
            "need an unexpired device profile for this UDID")


def ios(args):
    require(platform.system() == "Darwin", "requires macOS and Xcode")
    app = args.app.resolve(strict=True)
    parent = plistlib.loads((app / "Info.plist").read_bytes())["CFBundleIdentifier"]
    require(app.suffix == ".app" and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]+", parent),
            "invalid app bundle")
    extensions = []
    for path in (app / "PlugIns").glob("*.appex"):
        info = plistlib.loads((path / "Info.plist").read_bytes())
        if info.get("NSExtension", {}).get("NSExtensionPointIdentifier") == "com.apple.networkextension.packet-tunnel":
            extensions.append((path, info))
    require(len(extensions) == 1, "expected one packet tunnel in PlugIns")
    path, info = extensions[0]
    command("codesign", "--verify", "--strict", "--deep", str(app))
    signed = plistlib.loads(command("codesign", "-d", "--entitlements", ":-", str(path)))
    profile = plistlib.loads(command("security", "cms", "-D", "-i", str(path / "embedded.mobileprovision")))
    check_extension(info, signed, profile, parent, args.udid)
    print("PASS local packet tunnel signature and device profile")
    output = command("xcrun", "devicectl", "device", "process", "launch", "--device", args.udid,
                     "--console", parent, "--steer-packet-flow-test")
    verify_results(output, IOS)
    print("PASS iOS packet queue in test app")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    win = commands.add_parser("windows")
    win.add_argument("exe", type=Path)
    win.add_argument("sha256")
    win.set_defaults(run=windows)
    phone = commands.add_parser("android")
    phone.add_argument("serial")
    phone.add_argument("sha256")
    phone.add_argument("--instrument")
    phone.set_defaults(run=android)
    apple = commands.add_parser("ios")
    apple.add_argument("udid")
    apple.add_argument("app", type=Path)
    apple.set_defaults(run=ios)
    args = parser.parse_args()
    start = time.monotonic()
    try:
        args.run(args)
    except subprocess.TimeoutExpired:
        parser.exit(1, "FAIL command timed out\n")
    except (OSError, ValueError, KeyError, TypeError, plistlib.InvalidFileException) as exc:
        parser.exit(1, f"FAIL {exc}\n")
    print(f"elapsed {time.monotonic() - start:.1f} s")


if __name__ == "__main__":
    main()
