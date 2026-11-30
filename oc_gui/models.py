"""Data models for OpenConnect Linux GUI profiles and configuration.

Passwords are intentionally excluded from these models so they can never be
serialized to disk in plain text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
import uuid

SUPPORTED_PROTOCOLS: tuple[str, ...] = (
    "anyconnect",
    "gp",
    "pulse",
    "nc",
    "f5",
    "fortinet",
    "array",
)

PROTOCOL_LABELS: dict[str, str] = {
    "anyconnect": "Cisco AnyConnect / ocserv (anyconnect)",
    "gp": "Palo Alto GlobalProtect (gp)",
    "pulse": "Pulse Connect Secure (pulse)",
    "nc": "Juniper Network Connect (nc)",
    "f5": "F5 BIG-IP (f5)",
    "fortinet": "Fortinet FortiGate (fortinet)",
    "array": "Array Networks (array)",
}

ELEVATION_MODES: tuple[str, ...] = ("auto", "pkexec", "sudo", "none")

THEMES: tuple[str, ...] = ("dark", "light")

DEFAULT_DRAFT_KEYRING_ID = "__default__"


def new_profile_id() -> str:
    """Return a stable unique identifier for a connection profile."""
    return uuid.uuid4().hex[:12]


@dataclass
class ConnectionProfile:
    """Non-secret VPN connection settings for a single profile."""

    id: str = field(default_factory=new_profile_id)
    name: str = ""
    server: str = ""
    protocol: str = "anyconnect"
    authgroup: str = ""
    username: str = ""
    servercert: str = ""
    extra_args: str = ""
    no_passwd: bool = False
    no_dtls: bool = False
    remember_password: bool = False

    def __post_init__(self) -> None:
        self.id = str(self.id).strip() or new_profile_id()
        self.name = str(self.name).strip()
        self.server = str(self.server).strip()
        self.protocol = (
            self.protocol
            if self.protocol in SUPPORTED_PROTOCOLS
            else SUPPORTED_PROTOCOLS[0]
        )
        self.authgroup = str(self.authgroup).strip()
        self.username = str(self.username).strip()
        self.servercert = str(self.servercert).strip()
        self.extra_args = str(self.extra_args).strip()
        self.no_passwd = bool(self.no_passwd)
        self.no_dtls = bool(self.no_dtls)
        self.remember_password = bool(self.remember_password)

    @property
    def display_name(self) -> str:
        """Human-friendly display label for profile dropdowns and keyring labels."""
        if self.name:
            return self.name
        if self.username and self.server:
            return f"{self.username}@{self.server}"
        if self.server:
            return self.server
        return f"Profile ({self.id[:6]})"

    def to_dict(self) -> dict[str, Any]:
        """Serialize non-secret fields only. Passwords are NEVER included."""
        return {
            "id": self.id,
            "name": self.name,
            "server": self.server,
            "protocol": self.protocol,
            "authgroup": self.authgroup,
            "username": self.username,
            "servercert": self.servercert,
            "extra_args": self.extra_args,
            "no_passwd": self.no_passwd,
            "no_dtls": self.no_dtls,
            "remember_password": self.remember_password,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ConnectionProfile:
        """Deserialize a profile dictionary, ignoring any unexpected keys."""
        if not isinstance(data, dict):
            return cls()
        return cls(
            id=str(data.get("id") or new_profile_id()),
            name=str(data.get("name", "")),
            server=str(data.get("server", "")),
            protocol=str(data.get("protocol", "anyconnect")),
            authgroup=str(data.get("authgroup", "")),
            username=str(data.get("username", "")),
            servercert=str(data.get("servercert", "")),
            extra_args=str(data.get("extra_args", "")),
            no_passwd=bool(data.get("no_passwd", False)),
            no_dtls=bool(data.get("no_dtls", False)),
            remember_password=bool(data.get("remember_password", False)),
        )


@dataclass
class AppConfig:
    """Top-level persistent application configuration (non-secret)."""

    version: int = 1
    remember_connection: bool = True
    elevation: str = "auto"
    theme: str = "dark"
    last_profile_id: str = ""
    profiles: list[ConnectionProfile] = field(default_factory=list)
    draft: ConnectionProfile = field(
        default_factory=lambda: ConnectionProfile(id=DEFAULT_DRAFT_KEYRING_ID)
    )

    def __post_init__(self) -> None:
        self.remember_connection = bool(self.remember_connection)
        self.elevation = (
            self.elevation if self.elevation in ELEVATION_MODES else "auto"
        )
        self.theme = self.theme if self.theme in THEMES else "dark"
        self.last_profile_id = str(self.last_profile_id or "").strip()
        if not self.draft.id:
            self.draft.id = DEFAULT_DRAFT_KEYRING_ID

    def get_profile(self, profile_id: str) -> ConnectionProfile | None:
        for profile in self.profiles:
            if profile.id == profile_id:
                return profile
        return None

    def upsert_profile(self, profile: ConnectionProfile) -> None:
        for idx, existing in enumerate(self.profiles):
            if existing.id == profile.id:
                self.profiles[idx] = profile
                return
        self.profiles.append(profile)

    def remove_profile(self, profile_id: str) -> bool:
        before = len(self.profiles)
        self.profiles = [p for p in self.profiles if p.id != profile_id]
        if self.last_profile_id == profile_id:
            self.last_profile_id = self.profiles[0].id if self.profiles else ""
        return len(self.profiles) < before

    def all_keyring_ids(self) -> list[str]:
        ids = {DEFAULT_DRAFT_KEYRING_ID}
        for profile in self.profiles:
            ids.add(profile.id)
        if self.draft.id:
            ids.add(self.draft.id)
        return sorted(ids)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "remember_connection": self.remember_connection,
            "elevation": self.elevation,
            "theme": self.theme,
            "last_profile_id": self.last_profile_id,
            "profiles": [p.to_dict() for p in self.profiles],
            "draft": self.draft.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppConfig:
        if not isinstance(data, dict):
            return cls()
        raw_profiles = data.get("profiles", [])
        profiles: list[ConnectionProfile] = []
        if isinstance(raw_profiles, list):
            seen_ids: set[str] = set()
            for item in raw_profiles:
                if isinstance(item, dict):
                    profile = ConnectionProfile.from_dict(item)
                    if profile.id not in seen_ids:
                        seen_ids.add(profile.id)
                        profiles.append(profile)

        raw_draft = data.get("draft")
        if isinstance(raw_draft, dict):
            draft = ConnectionProfile.from_dict(raw_draft)
            if not draft.id:
                draft.id = DEFAULT_DRAFT_KEYRING_ID
        else:
            draft = ConnectionProfile(id=DEFAULT_DRAFT_KEYRING_ID)

        return cls(
            version=int(data.get("version", 1)),
            remember_connection=bool(data.get("remember_connection", True)),
            elevation=str(data.get("elevation", "auto")),
            theme=str(data.get("theme", "dark")),
            last_profile_id=str(data.get("last_profile_id", "")),
            profiles=profiles,
            draft=draft,
        )
