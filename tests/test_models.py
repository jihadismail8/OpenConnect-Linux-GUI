"""Unit tests for data models and serialization safety."""

from __future__ import annotations

import json
import unittest

from oc_gui.models import (
    AppConfig,
    ConnectionProfile,
    DEFAULT_DRAFT_KEYRING_ID,
    SUPPORTED_PROTOCOLS,
)


class TestModels(unittest.TestCase):
    def test_profile_sanitizes_fields_and_excludes_passwords(self) -> None:
        profile = ConnectionProfile(
            id="prof1",
            name="  Corp VPN  ",
            server="  vpn.example.com  ",
            protocol="gp",
            authgroup="  Engineering  ",
            username="  alice  ",
            servercert="  pin-sha256:abc  ",
            extra_args="  --os=linux  ",
            no_passwd=False,
            no_dtls=True,
            remember_password=True,
        )
        self.assertEqual(profile.name, "Corp VPN")
        self.assertEqual(profile.server, "vpn.example.com")
        self.assertEqual(profile.protocol, "gp")
        self.assertEqual(profile.authgroup, "Engineering")
        self.assertEqual(profile.username, "alice")
        self.assertEqual(profile.display_name, "Corp VPN")

        serialized = profile.to_dict()
        self.assertNotIn("password", serialized)
        restored = ConnectionProfile.from_dict(serialized)
        self.assertEqual(restored, profile)

    def test_invalid_protocol_defaults_safely(self) -> None:
        profile = ConnectionProfile(server="vpn.example.com", protocol="invalid_proto")
        self.assertEqual(profile.protocol, SUPPORTED_PROTOCOLS[0])

    def test_from_dict_ignores_unexpected_password_key(self) -> None:
        raw = {
            "id": "p1",
            "server": "vpn.example.com",
            "username": "bob",
            "password": "must-never-be-kept",
        }
        profile = ConnectionProfile.from_dict(raw)
        serialized_json = json.dumps(profile.to_dict())
        self.assertNotIn("must-never-be-kept", serialized_json)

    def test_app_config_upsert_remove_and_roundtrip(self) -> None:
        cfg = AppConfig()
        p1 = ConnectionProfile(id="a1", name="Work", server="work.vpn.example")
        p2 = ConnectionProfile(id="b2", name="Lab", server="lab.vpn.example")
        cfg.upsert_profile(p1)
        cfg.upsert_profile(p2)
        cfg.last_profile_id = "b2"

        # Update existing profile
        p1_updated = ConnectionProfile(
            id="a1", name="Work HQ", server="hq.vpn.example", authgroup="Staff"
        )
        cfg.upsert_profile(p1_updated)
        self.assertEqual(len(cfg.profiles), 2)
        self.assertEqual(cfg.get_profile("a1").name, "Work HQ")

        restored = AppConfig.from_dict(cfg.to_dict())
        self.assertEqual(len(restored.profiles), 2)
        self.assertEqual(restored.last_profile_id, "b2")
        self.assertIn(DEFAULT_DRAFT_KEYRING_ID, restored.all_keyring_ids())
        self.assertIn("a1", restored.all_keyring_ids())

        self.assertTrue(restored.remove_profile("b2"))
        self.assertEqual(restored.last_profile_id, "a1")
        self.assertFalse(restored.remove_profile("nonexistent"))


if __name__ == "__main__":
    unittest.main()
