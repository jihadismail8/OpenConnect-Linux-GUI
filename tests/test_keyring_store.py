"""Unit and live-system tests for keyring password storage."""

from __future__ import annotations

import shutil
import subprocess
import unittest
from unittest.mock import MagicMock, patch
import uuid

from oc_gui.keyring_store import (
    KeyringError,
    LibSecretGIBackend,
    SecretToolBackend,
    UnavailableKeyringBackend,
    create_keyring_backend,
)


class TestKeyringStoreUnit(unittest.TestCase):
    def test_secret_tool_passes_password_via_stdin_never_argv(self) -> None:
        calls: list[tuple[list[str], str | None]] = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), kwargs.get("input")))
            res = MagicMock()
            if cmd[1] == "lookup":
                res.returncode = 1
                res.stdout = ""
                res.stderr = ""
            else:
                res.returncode = 0
                res.stdout = ""
                res.stderr = ""
            return res

        with patch("subprocess.run", side_effect=fake_run):
            backend = SecretToolBackend(executable="/usr/bin/secret-tool")
            self.assertTrue(backend.available)
            secret_value = "S3cr3t!P@ssword#123"
            backend.store_password("prof_abc", secret_value, label="Work VPN")

        store_calls = [c for c in calls if len(c[0]) > 1 and c[0][1] == "store"]
        self.assertEqual(len(store_calls), 1)
        argv, stdin_data = store_calls[0]
        # Secret MUST NOT appear anywhere in CLI argv
        self.assertNotIn(secret_value, " ".join(argv))
        # Secret MUST be delivered via stdin
        self.assertEqual(stdin_data, secret_value)

    def test_unavailable_backend_does_not_crash_on_read_or_delete(self) -> None:
        backend = UnavailableKeyringBackend("no daemon")
        self.assertFalse(backend.available)
        self.assertIsNone(backend.get_password("p1"))
        backend.delete_password("p1")  # should not raise
        with self.assertRaises(KeyringError):
            backend.store_password("p1", "pw")

    def test_live_system_keyring_roundtrip(self) -> None:
        """Verify real store -> lookup -> delete against this host's Secret Service."""
        backend = create_keyring_backend(service="openconnect-linux-gui-selftest")
        if not backend.available:
            self.skipTest(f"No live keyring daemon available: {backend.status_message}")

        test_id = f"selftest-{uuid.uuid4().hex[:10]}"
        sample_pw = "T3st!Keyring$Value#99"
        try:
            backend.store_password(test_id, sample_pw, label="SelfTest")
            retrieved = backend.get_password(test_id)
            self.assertEqual(retrieved, sample_pw)

            backend.delete_password(test_id)
            self.assertIsNone(backend.get_password(test_id))
        finally:
            try:
                backend.delete_password(test_id)
            except KeyringError:
                pass

    def test_libsecret_gi_roundtrip_if_available(self) -> None:
        backend = LibSecretGIBackend(service="openconnect-linux-gui-selftest-gi")
        if not backend.available:
            self.skipTest(f"libsecret GI unavailable: {backend.status_message}")

        test_id = f"selftest-gi-{uuid.uuid4().hex[:10]}"
        sample_pw = "GI!Keyring$Value#42"
        try:
            backend.store_password(test_id, sample_pw, label="SelfTestGI")
            self.assertEqual(backend.get_password(test_id), sample_pw)
            backend.delete_password(test_id)
            self.assertIsNone(backend.get_password(test_id))
        finally:
            try:
                backend.delete_password(test_id)
            except KeyringError:
                pass


if __name__ == "__main__":
    unittest.main()
