"""XDG-compliant persistent storage for non-secret OpenConnect GUI settings."""

from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile

from . import APP_ID
from .models import AppConfig


def get_config_dir(override: Path | str | None = None) -> Path:
    """Return the XDG user config directory for OpenConnect Linux GUI."""
    if override is not None:
        return Path(override).expanduser()
    xdg_home = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg_home).expanduser() if xdg_home else Path.home() / ".config"
    return base / APP_ID


class ConfigStorage:
    """Loads, saves, and clears non-secret application config safely."""

    def __init__(self, config_dir: Path | str | None = None) -> None:
        self.config_dir = get_config_dir(config_dir)
        self.config_path = self.config_dir / "config.json"

    def load(self) -> tuple[AppConfig, str | None]:
        """Load config from disk.

        Returns (config, warning_message). If the file is missing, returns a
        fresh default config with no warning. If the file is corrupted, backs
        it up and returns a fresh config with a warning message.
        """
        if not self.config_path.exists():
            return AppConfig(), None

        try:
            raw = self.config_path.read_text(encoding="utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("Configuration root must be a JSON object.")
            return AppConfig.from_dict(data), None
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            backup_path = self.config_path.with_suffix(".json.bak")
            try:
                self.config_path.replace(backup_path)
                warning = (
                    f"Config file was unreadable ({exc}); backed up to "
                    f"{backup_path} and reset to defaults."
                )
            except OSError:
                warning = f"Config file was unreadable ({exc}); reset to defaults."
            return AppConfig(), warning

    def save(self, config: AppConfig) -> None:
        """Atomically save config JSON with restrictive (0600/0700) permissions."""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.config_dir, 0o700)
        except OSError:
            pass

        payload = json.dumps(config.to_dict(), indent=2, sort_keys=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".config-", suffix=".tmp", dir=str(self.config_dir)
        )
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.config_path)
            try:
                os.chmod(self.config_path, 0o600)
            except OSError:
                pass
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    def clear(self) -> None:
        """Delete the saved configuration file if it exists."""
        self.config_path.unlink(missing_ok=True)
