"""Secure password storage via the Linux system keyring (Secret Service).

Backend resolution order:
1. `secret-tool` (libsecret CLI) — passes secrets via stdin only (never argv).
2. `gi.repository.Secret` (PyGObject libsecret bindings).
3. `keyring` Python package (if installed).
4. Graceful unavailable fallback — never crashes and never writes plaintext
   passwords to disk.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import shutil
import subprocess
from typing import Iterable

from . import APP_ID


class KeyringError(RuntimeError):
    """Raised when a keyring read/write operation fails."""


class KeyringBackend(ABC):
    """Abstract interface for password persistence."""

    backend_name: str = "unknown"
    available: bool = False
    status_message: str = ""

    @abstractmethod
    def store_password(
        self, profile_id: str, password: str, label: str = ""
    ) -> None:
        """Store or overwrite the password for profile_id."""

    @abstractmethod
    def get_password(self, profile_id: str) -> str | None:
        """Retrieve the password for profile_id, or None if not stored."""

    @abstractmethod
    def delete_password(self, profile_id: str) -> None:
        """Delete any stored password for profile_id (idempotent)."""

    def clear_all(self, profile_ids: Iterable[str]) -> None:
        """Delete stored passwords for all given profile IDs."""
        for profile_id in profile_ids:
            try:
                self.delete_password(profile_id)
            except KeyringError:
                pass


class SecretToolBackend(KeyringBackend):
    """Secret Service backend powered by `secret-tool` (libsecret)."""

    backend_name = "secret-tool"

    def __init__(
        self,
        executable: str | None = None,
        service: str = APP_ID,
        timeout: float = 10.0,
    ) -> None:
        self._executable = executable or shutil.which("secret-tool")
        self._service = service
        self._timeout = timeout
        self.available = False
        self.status_message = "secret-tool not found"
        if self._executable:
            self.available, self.status_message = self._probe()

    def _probe(self) -> tuple[bool, str]:
        assert self._executable is not None
        try:
            proc = subprocess.run(
                [
                    self._executable,
                    "lookup",
                    "application",
                    self._service,
                    "profile_id",
                    "__probe_nonexistent__",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"secret-tool unavailable ({exc})"

        # Exit code 0 (found) or 1 (not found) with empty stderr indicates a
        # working Secret Service daemon.
        stderr = (proc.stderr or "").strip()
        if proc.returncode in (0, 1) and not stderr:
            return True, "System Secret Service (secret-tool)"
        return False, f"Secret Service unavailable ({stderr or f'exit {proc.returncode}'})"

    def store_password(
        self, profile_id: str, password: str, label: str = ""
    ) -> None:
        if not self.available or not self._executable:
            raise KeyringError(self.status_message)
        entry_label = (
            f"OpenConnect Linux GUI ({label})" if label else "OpenConnect Linux GUI"
        )
        # Pass the secret strictly via stdin, NEVER via CLI argv.
        try:
            proc = subprocess.run(
                [
                    self._executable,
                    "store",
                    f"--label={entry_label}",
                    "application",
                    self._service,
                    "profile_id",
                    profile_id,
                ],
                input=password,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise KeyringError(f"Failed to store password in keyring: {exc}") from exc

        if proc.returncode != 0:
            detail = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
            raise KeyringError(f"Keyring store failed: {detail}")

    def get_password(self, profile_id: str) -> str | None:
        if not self.available or not self._executable:
            return None
        try:
            proc = subprocess.run(
                [
                    self._executable,
                    "lookup",
                    "application",
                    self._service,
                    "profile_id",
                    profile_id,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise KeyringError(f"Failed to read password from keyring: {exc}") from exc

        if proc.returncode == 0:
            return proc.stdout
        if proc.returncode == 1 and not (proc.stderr or "").strip():
            return None
        detail = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
        raise KeyringError(f"Keyring lookup failed: {detail}")

    def delete_password(self, profile_id: str) -> None:
        if not self.available or not self._executable:
            return
        try:
            proc = subprocess.run(
                [
                    self._executable,
                    "clear",
                    "application",
                    self._service,
                    "profile_id",
                    profile_id,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise KeyringError(f"Failed to delete password from keyring: {exc}") from exc

        if proc.returncode not in (0, 1):
            detail = (proc.stderr or "").strip() or f"exit code {proc.returncode}"
            raise KeyringError(f"Keyring delete failed: {detail}")


class LibSecretGIBackend(KeyringBackend):
    """Secret Service backend via PyGObject (`gi.repository.Secret`)."""

    backend_name = "libsecret-gi"

    def __init__(self, service: str = APP_ID) -> None:
        self._service = service
        self._secret_mod = None
        self._schema = None
        self.available = False
        self.status_message = "libsecret GI bindings not available"
        try:
            import gi  # type: ignore[import-not-found]

            gi.require_version("Secret", "1")
            from gi.repository import Secret  # type: ignore[import-not-found]

            schema = Secret.Schema.new(
                f"org.openconnect.gui.{service}",
                Secret.SchemaFlags.NONE,
                {
                    "application": Secret.SchemaAttributeType.STRING,
                    "profile_id": Secret.SchemaAttributeType.STRING,
                },
            )
            # Probe daemon reachability cleanly
            Secret.password_lookup_sync(
                schema,
                {"application": self._service, "profile_id": "__probe_nonexistent__"},
                None,
            )
            self._secret_mod = Secret
            self._schema = schema
            self.available = True
            self.status_message = "System Secret Service (libsecret)"
        except Exception as exc:
            self.available = False
            self.status_message = f"libsecret unavailable ({type(exc).__name__})"

    def store_password(
        self, profile_id: str, password: str, label: str = ""
    ) -> None:
        if not self.available or self._secret_mod is None or self._schema is None:
            raise KeyringError(self.status_message)
        entry_label = (
            f"OpenConnect Linux GUI ({label})" if label else "OpenConnect Linux GUI"
        )
        try:
            ok = self._secret_mod.password_store_sync(
                self._schema,
                {"application": self._service, "profile_id": profile_id},
                self._secret_mod.COLLECTION_DEFAULT,
                entry_label,
                password,
                None,
            )
            if not ok:
                raise KeyringError("libsecret returned False while storing password")
        except KeyringError:
            raise
        except Exception as exc:
            raise KeyringError(f"libsecret store failed: {exc}") from exc

    def get_password(self, profile_id: str) -> str | None:
        if not self.available or self._secret_mod is None or self._schema is None:
            return None
        try:
            return self._secret_mod.password_lookup_sync(
                self._schema,
                {"application": self._service, "profile_id": profile_id},
                None,
            )
        except Exception as exc:
            raise KeyringError(f"libsecret lookup failed: {exc}") from exc

    def delete_password(self, profile_id: str) -> None:
        if not self.available or self._secret_mod is None or self._schema is None:
            return
        try:
            self._secret_mod.password_clear_sync(
                self._schema,
                {"application": self._service, "profile_id": profile_id},
                None,
            )
        except Exception as exc:
            raise KeyringError(f"libsecret delete failed: {exc}") from exc


class PythonKeyringBackend(KeyringBackend):
    """Fallback backend using the third-party Python `keyring` package if installed."""

    backend_name = "python-keyring"

    def __init__(self, service: str = APP_ID) -> None:
        self._service = service
        self._keyring = None
        self.available = False
        self.status_message = "python-keyring not installed"
        try:
            import keyring  # type: ignore[import-not-found]
            from keyring.backends.fail import Keyring as FailKeyring  # type: ignore[import-not-found]

            backend = keyring.get_keyring()
            if isinstance(backend, FailKeyring):
                self.status_message = "python-keyring has no active system backend"
                return
            self._keyring = keyring
            self.available = True
            self.status_message = f"System Keyring ({backend.__class__.__name__})"
        except Exception as exc:
            self.available = False
            self.status_message = f"python-keyring unavailable ({type(exc).__name__})"

    def store_password(
        self, profile_id: str, password: str, label: str = ""
    ) -> None:
        if not self.available or self._keyring is None:
            raise KeyringError(self.status_message)
        try:
            self._keyring.set_password(self._service, profile_id, password)
        except Exception as exc:
            raise KeyringError(f"keyring store failed: {exc}") from exc

    def get_password(self, profile_id: str) -> str | None:
        if not self.available or self._keyring is None:
            return None
        try:
            return self._keyring.get_password(self._service, profile_id)
        except Exception as exc:
            raise KeyringError(f"keyring lookup failed: {exc}") from exc

    def delete_password(self, profile_id: str) -> None:
        if not self.available or self._keyring is None:
            return
        try:
            self._keyring.delete_password(self._service, profile_id)
        except Exception:
            # Treat missing password as already deleted.
            pass


class UnavailableKeyringBackend(KeyringBackend):
    """Safe no-op backend when no system keyring daemon is accessible."""

    backend_name = "unavailable"
    available = False

    def __init__(self, reason: str = "") -> None:
        self.status_message = reason or (
            "System keyring unavailable (install libsecret-tools / gnome-keyring "
            "or python3-keyring). Passwords will not be saved to disk."
        )

    def store_password(
        self, profile_id: str, password: str, label: str = ""
    ) -> None:
        raise KeyringError(self.status_message)

    def get_password(self, profile_id: str) -> str | None:
        return None

    def delete_password(self, profile_id: str) -> None:
        return None


def create_keyring_backend(service: str = APP_ID) -> KeyringBackend:
    """Auto-detect and return the best available system keyring backend."""
    reasons: list[str] = []

    for factory in (
        lambda: SecretToolBackend(service=service),
        lambda: LibSecretGIBackend(service=service),
        lambda: PythonKeyringBackend(service=service),
    ):
        backend = factory()
        if backend.available:
            return backend
        reasons.append(f"{backend.backend_name}: {backend.status_message}")

    summary = (
        "System keyring unavailable — passwords will not be stored on disk. "
        f"({'; '.join(reasons)})"
    )
    return UnavailableKeyringBackend(reason=summary)
