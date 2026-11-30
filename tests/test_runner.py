"""Unit and subprocess lifecycle tests for OpenConnectRunner."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
import unittest

from oc_gui.models import ConnectionProfile
from oc_gui.runner import (
    ConnectionState,
    OpenConnectRunner,
    ValidationError,
    build_openconnect_command,
    redact_secrets,
    resolve_elevation,
)


FAKE_OPENCONNECT_SCRIPT = """#!{python}
import signal
import sys
import time

running = True

def handle_sigint(signum, frame):
    global running
    print("Caught SIGINT; running vpnc-script cleanup", flush=True)
    running = False

signal.signal(signal.SIGINT, handle_sigint)
signal.signal(signal.SIGTERM, handle_sigint)

print("ARGV:" + "|".join(sys.argv[1:]), flush=True)
if "--passwd-on-stdin" in sys.argv:
    pw = sys.stdin.readline().rstrip("\\n")
    print(f"PW_LEN={{len(pw)}}", flush=True)

print("Connected as 10.10.0.2, using SSL, with DTLS", flush=True)
print("Enter 2FA code:", flush=True)
otp = sys.stdin.readline().rstrip("\\n")
if otp:
    print(f"OTP_OK={{len(otp)}}", flush=True)

while running:
    time.sleep(0.05)

print("Clean shutdown complete", flush=True)
sys.exit(0)
"""


class TestRunner(unittest.TestCase):
    def test_command_builder_excludes_password_and_uses_safe_flags(self) -> None:
        profile = ConnectionProfile(
            server="vpn.example.com:443",
            protocol="gp",
            authgroup="Engineering",
            username="alice",
            servercert="pin-sha256:deadbeef",
            extra_args='--useragent "AnyConnect Linux" --timestamp',
            no_dtls=True,
        )
        cmd = build_openconnect_command(
            profile, has_password=True, openconnect_bin="/usr/sbin/openconnect"
        )
        self.assertEqual(cmd[0], "/usr/sbin/openconnect")
        self.assertIn("--protocol=gp", cmd)
        self.assertIn("--user=alice", cmd)
        self.assertIn("--authgroup=Engineering", cmd)
        self.assertIn("--servercert=pin-sha256:deadbeef", cmd)
        self.assertIn("--no-dtls", cmd)
        self.assertIn("--passwd-on-stdin", cmd)
        self.assertIn("--useragent", cmd)
        self.assertIn("AnyConnect Linux", cmd)
        self.assertIn("--timestamp", cmd)
        self.assertEqual(cmd[-1], "--server=vpn.example.com:443")

    def test_command_builder_rejects_flag_injection_and_bad_extra_args(self) -> None:
        with self.assertRaises(ValidationError):
            build_openconnect_command(
                ConnectionProfile(server=""), has_password=False, openconnect_bin="/bin/true"
            )
        with self.assertRaises(ValidationError):
            build_openconnect_command(
                ConnectionProfile(server="--script=/tmp/evil"),
                has_password=False,
                openconnect_bin="/bin/true",
            )
        with self.assertRaises(ValidationError):
            build_openconnect_command(
                ConnectionProfile(server="vpn.example.com; rm -rf /"),
                has_password=False,
                openconnect_bin="/bin/true",
            )
        with self.assertRaises(ValidationError):
            build_openconnect_command(
                ConnectionProfile(server="vpn.example.com", extra_args="--background"),
                has_password=False,
                openconnect_bin="/bin/true",
            )
        with self.assertRaises(ValidationError):
            build_openconnect_command(
                ConnectionProfile(server="vpn.example.com", extra_args='--os="unterminated'),
                has_password=False,
                openconnect_bin="/bin/true",
            )

    def test_elevation_resolution(self) -> None:
        def fake_which(name: str) -> str | None:
            return {"pkexec": "/usr/bin/pkexec", "sudo": "/usr/bin/sudo"}.get(name)

        spec_auto = resolve_elevation("auto", euid=1000, which_fn=fake_which)
        self.assertEqual(spec_auto.mode, "pkexec")
        self.assertEqual(spec_auto.prefix, ["/usr/bin/pkexec"])

        spec_root = resolve_elevation("auto", euid=0, which_fn=fake_which)
        self.assertEqual(spec_root.mode, "none")
        self.assertEqual(spec_root.prefix, [])

        spec_none = resolve_elevation("none", euid=1000, which_fn=fake_which)
        self.assertEqual(spec_none.prefix, [])

    def test_secret_redaction(self) -> None:
        out = redact_secrets("Auth failed for MySecret!123 on server", ["MySecret!123"])
        self.assertNotIn("MySecret!123", out)
        self.assertIn("[REDACTED]", out)

    def test_real_subprocess_stdin_password_interactive_prompt_and_sigint(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_oc = Path(tmp) / "fake_openconnect.py"
            fake_oc.write_text(
                FAKE_OPENCONNECT_SCRIPT.format(python=sys.executable),
                encoding="utf-8",
            )
            os.chmod(fake_oc, stat.S_IRWXU)

            outputs: list[str] = []
            states: list[ConnectionState] = []
            exited = threading.Event()
            exit_codes: list[int | None] = []

            runner = OpenConnectRunner(
                on_output=outputs.append,
                on_state_change=states.append,
                on_exit=lambda code: (exit_codes.append(code), exited.set()),
            )

            profile = ConnectionProfile(
                server="vpn.test.local",
                protocol="anyconnect",
                authgroup="Devs",
                username="tester",
            )
            secret_pw = "SuperSecret#Password!42"
            argv = runner.connect(
                profile,
                password=secret_pw,
                elevation_mode="none",
                openconnect_bin=str(fake_oc),
            )
            # Password must NEVER appear in command line argv
            self.assertNotIn(secret_pw, " ".join(argv))

            # Wait until connected marker is parsed
            deadline = time.monotonic() + 5.0
            while runner.state != ConnectionState.CONNECTED and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertEqual(runner.state, ConnectionState.CONNECTED)

            # Send hidden 2FA input
            runner.send_input("987654", sensitive=True)
            time.sleep(0.2)

            # Gracefully disconnect via SIGINT
            stopped = runner.disconnect(timeout=5.0)
            self.assertTrue(stopped)
            self.assertTrue(exited.wait(timeout=5.0))
            self.assertEqual(exit_codes, [0])

            combined = "".join(outputs)
            self.assertNotIn(secret_pw, combined)
            self.assertNotIn("987654", combined)
            self.assertIn(f"PW_LEN={len(secret_pw)}", combined)
            self.assertIn("OTP_OK=6", combined)
            self.assertIn("Caught SIGINT; running vpnc-script cleanup", combined)
            self.assertIn("Clean shutdown complete", combined)
            self.assertEqual(runner.state, ConnectionState.DISCONNECTED)


if __name__ == "__main__":
    unittest.main()
