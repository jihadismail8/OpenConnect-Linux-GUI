"""End-to-end GUI persistence, profile, and credential clearing tests."""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
import tkinter as tk
import unittest

from oc_gui.app import OpenConnectApp
from oc_gui.keyring_store import KeyringBackend, UnavailableKeyringBackend
from oc_gui.storage import ConfigStorage


class MemoryKeyringBackend(KeyringBackend):
    """In-memory KeyringBackend for deterministic GUI persistence tests."""

    backend_name = "memory-test"
    available = True
    status_message = "In-memory test keyring"

    def __init__(self) -> None:
        self._store: dict[str, str] = {}

    def store_password(self, profile_id: str, password: str, label: str = "") -> None:
        self._store[profile_id] = password

    def get_password(self, profile_id: str) -> str | None:
        return self._store.get(profile_id)

    def delete_password(self, profile_id: str) -> None:
        self._store.pop(profile_id, None)


def _display_available() -> bool:
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


@unittest.skipUnless(_display_available(), "No GUI display available")
class TestAppGUI(unittest.TestCase):
    def test_persistence_across_restarts_and_clear_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = ConfigStorage(config_dir=Path(tmp) / "oc-cfg")
            keyring = MemoryKeyringBackend()

            # Launch #1: enter connection info, save profile, persist & quit
            root1 = tk.Tk()
            root1.withdraw()
            app1 = OpenConnectApp(root=root1, storage=storage, keyring=keyring)
            app1.profile_name_var.set("Office VPN")
            app1.server_var.set("vpn.office.example")
            app1.protocol_var.set("gp")
            app1.authgroup_var.set("Engineering")
            app1.username_var.set("jihad")
            app1.password_var.set("MySecret!Pass")
            app1.servercert_var.set("pin-sha256:abcd")
            app1.extra_args_var.set("--timestamp")
            app1.no_dtls_var.set(True)
            app1.elevation_var.set("pkexec")
            app1.remember_connection_var.set(True)
            app1.remember_password_var.set(True)
            app1.save_current_profile()
            app1.on_quit()

            # Verify password is NOT stored in config.json
            raw_cfg = storage.config_path.read_text(encoding="utf-8")
            self.assertNotIn("MySecret!Pass", raw_cfg)
            self.assertIn("vpn.office.example", raw_cfg)
            self.assertIn("Engineering", raw_cfg)

            # Launch #2: verify all fields AND password auto-populate on startup
            root2 = tk.Tk()
            root2.withdraw()
            app2 = OpenConnectApp(root=root2, storage=storage, keyring=keyring)
            self.assertEqual(app2.profile_name_var.get(), "Office VPN")
            self.assertEqual(app2.server_var.get(), "vpn.office.example")
            self.assertEqual(app2.protocol_var.get(), "gp")
            self.assertEqual(app2.authgroup_var.get(), "Engineering")
            self.assertEqual(app2.username_var.get(), "jihad")
            self.assertEqual(app2.password_var.get(), "MySecret!Pass")
            self.assertEqual(app2.servercert_var.get(), "pin-sha256:abcd")
            self.assertEqual(app2.extra_args_var.get(), "--timestamp")
            self.assertTrue(app2.no_dtls_var.get())
            self.assertEqual(app2.elevation_var.get(), "pkexec")
            self.assertTrue(app2.remember_password_var.get())

            # Clear saved credentials and verify password is gone on Launch #3
            app2.clear_saved_credentials()
            self.assertEqual(app2.password_var.get(), "")
            self.assertFalse(app2.remember_password_var.get())
            app2.on_quit()

            root3 = tk.Tk()
            root3.withdraw()
            app3 = OpenConnectApp(root=root3, storage=storage, keyring=keyring)
            self.assertEqual(app3.server_var.get(), "vpn.office.example")
            self.assertEqual(app3.username_var.get(), "jihad")
            self.assertEqual(app3.password_var.get(), "")
            self.assertFalse(app3.remember_password_var.get())
            app3.on_quit()

    def test_draft_remembered_without_saving_named_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = ConfigStorage(config_dir=Path(tmp) / "oc-draft")
            keyring = MemoryKeyringBackend()

            root1 = tk.Tk()
            root1.withdraw()
            app1 = OpenConnectApp(root=root1, storage=storage, keyring=keyring)
            app1.server_var.set("quick.vpn.example")
            app1.authgroup_var.set("Remote")
            app1.username_var.set("user1")
            app1.password_var.set("DraftSecret!")
            app1.remember_connection_var.set(True)
            app1.remember_password_var.set(True)
            app1.on_quit()

            root2 = tk.Tk()
            root2.withdraw()
            app2 = OpenConnectApp(root=root2, storage=storage, keyring=keyring)
            self.assertEqual(app2.server_var.get(), "quick.vpn.example")
            self.assertEqual(app2.authgroup_var.get(), "Remote")
            self.assertEqual(app2.username_var.get(), "user1")
            self.assertEqual(app2.password_var.get(), "DraftSecret!")
            app2.on_quit()

    def test_graceful_handling_when_keyring_unavailable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = ConfigStorage(config_dir=Path(tmp) / "oc-nokeyring")
            keyring = UnavailableKeyringBackend("No Secret Service daemon")

            root = tk.Tk()
            root.withdraw()
            app = OpenConnectApp(root=root, storage=storage, keyring=keyring)
            self.assertFalse(app.remember_password_var.get())
            self.assertEqual(str(app.remember_pass_check.cget("state")), "disabled")
            self.assertIn("Keyring unavailable", app.keyring_status_label.cget("text"))
            app.server_var.set("vpn.fallback.example")
            app.on_quit()

            # Non-secret fields still persist cleanly
            loaded, warning = storage.load()
            self.assertIsNone(warning)
            self.assertEqual(loaded.draft.server, "vpn.fallback.example")

    def test_multiple_profiles_switch_and_persist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            storage = ConfigStorage(config_dir=Path(tmp) / "oc-multi")
            keyring = MemoryKeyringBackend()

            root1 = tk.Tk()
            root1.withdraw()
            app1 = OpenConnectApp(root=root1, storage=storage, keyring=keyring)

            app1.profile_name_var.set("Work")
            app1.server_var.set("vpn.work.example")
            app1.authgroup_var.set("Corp")
            app1.username_var.set("alice")
            app1.password_var.set("WorkPass1!")
            app1.remember_password_var.set(True)
            app1.save_current_profile()

            app1.new_profile()
            app1.profile_name_var.set("Staging")
            app1.server_var.set("vpn.staging.example")
            app1.protocol_var.set("pulse")
            app1.authgroup_var.set("QA")
            app1.username_var.set("bob")
            app1.password_var.set("StagePass2!")
            app1.remember_password_var.set(True)
            app1.save_current_profile()

            # Switch back to profile index 1 ("Work")
            app1.profile_combo.current(1)
            app1._on_profile_selected()
            self.assertEqual(app1.server_var.get(), "vpn.work.example")
            self.assertEqual(app1.username_var.get(), "alice")
            self.assertEqual(app1.password_var.get(), "WorkPass1!")
            app1.on_quit()

            # Reopen: last selected profile ("Work") should load, and "Staging" stays available
            root2 = tk.Tk()
            root2.withdraw()
            app2 = OpenConnectApp(root=root2, storage=storage, keyring=keyring)
            self.assertEqual(len(app2.config.profiles), 2)
            self.assertEqual(app2.server_var.get(), "vpn.work.example")
            self.assertEqual(app2.password_var.get(), "WorkPass1!")
            app2.profile_combo.current(2)
            app2._on_profile_selected()
            self.assertEqual(app2.server_var.get(), "vpn.staging.example")
            self.assertEqual(app2.protocol_var.get(), "pulse")
            self.assertEqual(app2.password_var.get(), "StagePass2!")
            app2.on_quit()


if __name__ == "__main__":
    unittest.main()
