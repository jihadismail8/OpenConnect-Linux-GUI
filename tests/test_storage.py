"""Unit tests for XDG config persistence, permissions, and corrupt-file recovery."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from oc_gui.models import AppConfig, ConnectionProfile
from oc_gui.storage import ConfigStorage, get_config_dir


class TestStorage(unittest.TestCase):
    def test_xdg_config_home_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": tmp}, clear=False):
                resolved = get_config_dir()
                self.assertEqual(resolved, Path(tmp) / "openconnect-linux-gui")

    def test_save_load_permissions_and_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = ConfigStorage(config_dir=Path(tmp) / "cfg")
            cfg = AppConfig(
                remember_connection=True,
                elevation="pkexec",
                theme="light",
                last_profile_id="work1",
                profiles=[
                    ConnectionProfile(
                        id="work1",
                        name="Work",
                        server="vpn.corp.example",
                        protocol="pulse",
                        authgroup="Employees",
                        username="jihad",
                        servercert="pin-sha256:xyz",
                        extra_args="--os=linux-64",
                        no_dtls=True,
                        remember_password=True,
                    )
                ],
            )
            storage.save(cfg)

            self.assertTrue(storage.config_path.is_file())
            dir_mode = stat.S_IMODE(storage.config_dir.stat().st_mode)
            file_mode = stat.S_IMODE(storage.config_path.stat().st_mode)
            self.assertEqual(dir_mode, 0o700)
            self.assertEqual(file_mode, 0o600)

            loaded, warning = storage.load()
            self.assertIsNone(warning)
            self.assertEqual(loaded.elevation, "pkexec")
            self.assertEqual(loaded.theme, "light")
            self.assertEqual(loaded.last_profile_id, "work1")
            self.assertEqual(len(loaded.profiles), 1)
            self.assertEqual(loaded.profiles[0].authgroup, "Employees")
            self.assertEqual(loaded.profiles[0].protocol, "pulse")
            self.assertTrue(loaded.profiles[0].no_dtls)

            storage.clear()
            self.assertFalse(storage.config_path.exists())

    def test_corrupt_json_is_backed_up_and_recovered(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = ConfigStorage(config_dir=tmp)
            storage.config_path.write_text("{not valid json", encoding="utf-8")

            loaded, warning = storage.load()
            self.assertIsNotNone(warning)
            self.assertEqual(loaded.profiles, [])
            self.assertTrue(storage.config_path.with_suffix(".json.bak").is_file())


if __name__ == "__main__":
    unittest.main()
