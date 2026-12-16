"""Host tests for native command dispatch. No device tools are invoked."""
from datetime import datetime, timezone, timedelta
import hashlib
from pathlib import Path
import plistlib
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import run


def results(markers):
    return "".join("PASS " + item + " ok\r\n" for item in markers).encode()


@patch("run.print", new=lambda *args, **kwargs: None, create=True)
class NativeTests(unittest.TestCase):
    def test_bad_output(self):
        for markers in (run.WINDOWS, run.ANDROID, run.IOS):
            good = results(markers)
            run.verify_results(good, markers)
            for bad in (good + good, good + b"FAIL test\n", results(markers[1:]), b""):
                with self.assertRaises(ValueError):
                    run.verify_results(bad, markers)

    @patch("run.platform.system", return_value="Windows")
    @patch("run.platform.machine", return_value="AMD64")
    @patch("run.command", return_value=results(run.WINDOWS))
    def test_windows(self, call, *_):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "test app.exe"
            exe.write_bytes(b"test")
            args = SimpleNamespace(exe=exe, sha256="0"*64)
            with self.assertRaises(ValueError):
                run.windows(args)
            call.assert_not_called()
            args.sha256 = hashlib.sha256(b"test").hexdigest()
            run.windows(args)
            self.assertEqual(call.call_count, 100)
            call.side_effect = subprocess.TimeoutExpired("exe", 90)
            with self.assertRaisesRegex(ValueError, "cycle 1"):
                run.windows(args)

    @patch("run.command")
    def test_android(self, call):
        args = SimpleNamespace(serial="lab", sha256="a"*64, instrument="org.steer.tests/.Runner")
        fixture = [b"31", b"arm64-v8a", (args.sha256 + "  " + run.ANDROID_EXE).encode(),
                   results(run.ANDROID)]
        call.side_effect = fixture + [b"OK (2 tests)\n"]
        run.android(args)
        for invocation in call.call_args_list:
            self.assertEqual(invocation.args[:4], ("adb", "-s", "lab", "shell"))
        call.side_effect = fixture + [b"OK (0 tests)\n"]
        with self.assertRaises(ValueError):
            run.android(args)
        args.sha256 = "b"*64
        call.side_effect = fixture
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            run.android(args)

    @patch("run.platform.system", return_value="Darwin")
    @patch("run.command")
    def test_ios(self, call, *_):
        ent = {run.EXTENSION: ["packet-tunnel-provider"],
               "com.apple.developer.team-identifier": "team",
               "application-identifier": "team.example.lab.tunnel"}
        profile = {"Entitlements": ent, "ProvisionedDevices": ["phone"], "TeamIdentifier": ["team"],
                   "ApplicationIdentifierPrefix": ["team"], "ExpirationDate": datetime.now(timezone.utc).replace(tzinfo=None)+timedelta(days=1)}
        info = {"CFBundleIdentifier": "example.lab.tunnel",
                "NSExtension": {"NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"}}
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "lab.app"
            ext = app / "PlugIns" / "tunnel.appex"
            ext.mkdir(parents=True)
            (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "example.lab"}))
            (ext / "Info.plist").write_bytes(plistlib.dumps(info))
            args = SimpleNamespace(udid="phone", app=app)
            call.side_effect = [b"", plistlib.dumps(ent), plistlib.dumps(profile), results(run.IOS)]
            run.ios(args)
            self.assertEqual(call.call_args.args[-3:], ("--console", "example.lab", "--steer-packet-flow-test"))
            for changes in ({"ProvisionedDevices": []}, {"ExpirationDate": datetime(2000,1,1)},
                            {"Entitlements": {**ent, run.EXTENSION: []}},
                            {"Entitlements": {**ent, "application-identifier": "team.other"}}):
                with self.assertRaises(ValueError):
                    run.check_extension(info, ent, {**profile, **changes}, "example.lab", "phone")

    @patch("run.subprocess.run")
    def test_exit_status(self, call):
        call.return_value = SimpleNamespace(returncode=1, stdout=results(run.IOS))
        with self.assertRaises(ValueError):
            run.command("tool")


if __name__ == "__main__":
    unittest.main()
