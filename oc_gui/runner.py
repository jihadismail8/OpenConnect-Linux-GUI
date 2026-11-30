"""Safe OpenConnect subprocess builder and lifecycle manager.

Security & Linux lifecycle guarantees:
- Never executes commands via `shell=True`.
- Never puts passwords in CLI argv or logs; passwords are written to stdin only.
- Uses Polkit (`pkexec`) or `sudo -A` (graphical askpass) when elevation is needed.
- Disconnects gracefully with `SIGINT` targeted only at this runner's OpenConnect
  process (so `vpnc-script` restores DNS and routing tables cleanly), never
  `killall -9 openconnect`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from typing import Callable

from .models import ConnectionProfile, ELEVATION_MODES, SUPPORTED_PROTOCOLS


class ConnectionState(str, Enum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"
    DISCONNECTING = "disconnecting"


class ValidationError(ValueError):
    """Raised when connection parameters fail validation."""


_DISALLOWED_EXTRA_FLAGS = {
    "--passwd-on-stdin",
    "-b",
    "--background",
}

_CONNECTED_MARKERS = (
    "configured as ",
    "connected as ",
    "established dtls connection",
    "session authentication will expire",
    "cstp connected",
)


def validate_profile_for_connect(profile: ConnectionProfile) -> None:
    """Validate connection fields before launching OpenConnect."""
    server = profile.server.strip()
    if not server:
        raise ValidationError("Server / Gateway URL is required.")
    if server.startswith("-"):
        raise ValidationError("Server / Gateway URL cannot start with '-'.")
    if any(ch.isspace() or ord(ch) < 32 for ch in server):
        raise ValidationError(
            "Server / Gateway URL cannot contain whitespace or control characters."
        )

    if profile.protocol not in SUPPORTED_PROTOCOLS:
        raise ValidationError(f"Unsupported protocol: {profile.protocol}")

    for field_name, value in (
        ("Username", profile.username),
        ("VPN Group / Authgroup", profile.authgroup),
        ("Server certificate fingerprint", profile.servercert),
    ):
        if any(ch in ("\r", "\n", "\x00") for ch in value):
            raise ValidationError(f"{field_name} contains invalid control characters.")

    if profile.extra_args.strip():
        try:
            tokens = shlex.split(profile.extra_args)
        except ValueError as exc:
            raise ValidationError(f"Invalid Extra Arguments syntax: {exc}") from exc
        for token in tokens:
            base_flag = token.split("=", 1)[0]
            if base_flag in _DISALLOWED_EXTRA_FLAGS:
                raise ValidationError(
                    f"Extra Arguments cannot include '{base_flag}' (managed by the GUI)."
                )


def build_openconnect_command(
    profile: ConnectionProfile,
    *,
    has_password: bool,
    openconnect_bin: str | None = None,
) -> list[str]:
    """Construct the exact OpenConnect argv list (without any secrets)."""
    validate_profile_for_connect(profile)

    binary = openconnect_bin or shutil.which("openconnect")
    if not binary:
        raise FileNotFoundError(
            "The 'openconnect' binary was not found in PATH. "
            "Install it with your package manager (e.g. 'sudo apt install openconnect')."
        )

    cmd: list[str] = [binary, f"--protocol={profile.protocol}"]

    if profile.username:
        cmd.append(f"--user={profile.username}")

    if profile.authgroup:
        cmd.append(f"--authgroup={profile.authgroup}")

    if profile.servercert:
        cmd.append(f"--servercert={profile.servercert}")

    if profile.no_dtls:
        cmd.append("--no-dtls")

    if profile.no_passwd:
        cmd.append("--no-passwd")
    elif has_password:
        cmd.append("--passwd-on-stdin")

    if profile.extra_args.strip():
        cmd.extend(shlex.split(profile.extra_args))

    # Passing --server=<value> prevents any ambiguity with positional flags.
    cmd.append(f"--server={profile.server.strip()}")
    return cmd


def redact_secrets(text: str, secrets: list[str]) -> str:
    """Replace any non-empty secret values in text with a placeholder."""
    redacted = text
    for secret in secrets:
        if secret and secret in redacted:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


@dataclass
class ElevationSpec:
    """Resolved privilege elevation wrapper."""

    mode: str
    prefix: list[str]
    env_overrides: dict[str, str]
    cleanup_paths: list[Path]


def _create_zenity_askpass(zenity_path: str) -> Path:
    """Create a private (0700) temporary SUDO_ASKPASS script using zenity."""
    fd, path_str = tempfile.mkstemp(prefix="oc-gui-askpass-", suffix=".sh")
    script_path = Path(path_str)
    script = (
        "#!/bin/sh\n"
        f"exec {shlex.quote(zenity_path)} --password "
        '--title="OpenConnect Linux GUI — Administrator Authentication"\n'
    )
    os.fchmod(fd, 0o700)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(script)
    return script_path


def resolve_elevation(
    mode: str,
    *,
    euid: int | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> ElevationSpec:
    """Resolve privilege escalation command prefix for running OpenConnect."""
    if mode not in ELEVATION_MODES:
        mode = "auto"

    effective_uid = os.geteuid() if euid is None else euid
    if mode == "none" or (mode == "auto" and effective_uid == 0):
        return ElevationSpec(mode="none", prefix=[], env_overrides={}, cleanup_paths=[])

    pkexec_bin = which_fn("pkexec")
    sudo_bin = which_fn("sudo")

    if mode == "pkexec" or (mode == "auto" and pkexec_bin):
        if not pkexec_bin:
            raise FileNotFoundError(
                "'pkexec' (Polkit) is not installed. Switch Elevation to 'sudo' or 'none'."
            )
        return ElevationSpec(
            mode="pkexec",
            prefix=[pkexec_bin],
            env_overrides={},
            cleanup_paths=[],
        )

    if mode in ("sudo", "auto"):
        if not sudo_bin:
            raise FileNotFoundError(
                "Neither 'pkexec' nor 'sudo' was found. Run as root or switch Elevation to 'none'."
            )
        askpass = os.environ.get("SUDO_ASKPASS") or which_fn("ssh-askpass")
        cleanup: list[Path] = []
        if not askpass:
            zenity = which_fn("zenity")
            if zenity:
                script = _create_zenity_askpass(zenity)
                askpass = str(script)
                cleanup.append(script)
        if askpass:
            return ElevationSpec(
                mode="sudo",
                prefix=[sudo_bin, "-A"],
                env_overrides={"SUDO_ASKPASS": askpass},
                cleanup_paths=cleanup,
            )
        return ElevationSpec(
            mode="sudo",
            prefix=[sudo_bin],
            env_overrides={},
            cleanup_paths=[],
        )

    return ElevationSpec(mode="none", prefix=[], env_overrides={}, cleanup_paths=[])


def find_descendant_pids(root_pid: int) -> list[int]:
    """Walk /proc to find all descendant PIDs of root_pid (children first)."""
    descendants: list[int] = []
    visited: set[int] = set()

    def _walk(pid: int) -> None:
        if pid in visited:
            return
        visited.add(pid)
        task_dir = Path(f"/proc/{pid}/task")
        if not task_dir.is_dir():
            return
        for tid_entry in task_dir.iterdir():
            children_file = tid_entry / "children"
            try:
                content = children_file.read_text(encoding="utf-8").strip()
            except OSError:
                continue
            for token in content.split():
                try:
                    child_pid = int(token)
                except ValueError:
                    continue
                _walk(child_pid)
                if child_pid not in descendants:
                    descendants.append(child_pid)

    _walk(root_pid)
    return descendants


def _read_proc_comm(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/comm").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


class OpenConnectRunner:
    """Manages a single OpenConnect VPN process with streaming I/O and clean shutdown."""

    def __init__(
        self,
        *,
        on_output: Callable[[str], None] | None = None,
        on_state_change: Callable[[ConnectionState], None] | None = None,
        on_exit: Callable[[int | None], None] | None = None,
    ) -> None:
        self._on_output = on_output or (lambda _text: None)
        self._on_state_change = on_state_change or (lambda _state: None)
        self._on_exit = on_exit or (lambda _code: None)

        self._lock = threading.RLock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._elevation: ElevationSpec | None = None
        self._state = ConnectionState.DISCONNECTED
        self._active_secrets: list[str] = []
        self._reader_thread: threading.Thread | None = None

    @property
    def state(self) -> ConnectionState:
        with self._lock:
            return self._state

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def _set_state(self, new_state: ConnectionState) -> None:
        with self._lock:
            if self._state == new_state:
                return
            self._state = new_state
        self._on_state_change(new_state)

    def _emit_output(self, text: str) -> None:
        with self._lock:
            secrets = list(self._active_secrets)
        safe_text = redact_secrets(text, secrets)
        self._on_output(safe_text)

    def connect(
        self,
        profile: ConnectionProfile,
        *,
        password: str = "",
        elevation_mode: str = "auto",
        openconnect_bin: str | None = None,
    ) -> list[str]:
        """Start OpenConnect asynchronously. Returns the redacted display argv."""
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                raise RuntimeError("A VPN connection is already active.")

        use_password = bool(password) and not profile.no_passwd
        oc_cmd = build_openconnect_command(
            profile,
            has_password=use_password,
            openconnect_bin=openconnect_bin,
        )
        elevation = resolve_elevation(elevation_mode)
        full_cmd = elevation.prefix + oc_cmd

        env = os.environ.copy()
        env.update(elevation.env_overrides)

        self._set_state(ConnectionState.CONNECTING)
        self._emit_output(
            f"[oc-gui] Starting: {' '.join(shlex.quote(arg) for arg in full_cmd)}\n"
        )

        try:
            proc = subprocess.Popen(
                full_cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                bufsize=0,
            )
        except Exception:
            self._cleanup_elevation(elevation)
            self._set_state(ConnectionState.DISCONNECTED)
            raise

        with self._lock:
            self._proc = proc
            self._elevation = elevation
            self._active_secrets = [password] if use_password else []

        if use_password and proc.stdin is not None:
            try:
                proc.stdin.write((password + "\n").encode("utf-8"))
                proc.stdin.flush()
            except OSError as exc:
                self._emit_output(f"[oc-gui] Warning: failed sending password on stdin: {exc}\n")

        self._reader_thread = threading.Thread(
            target=self._read_loop,
            args=(proc, elevation),
            daemon=True,
            name="openconnect-reader",
        )
        self._reader_thread.start()
        return full_cmd

    def send_input(self, text: str, *, sensitive: bool = False) -> None:
        """Send an interactive response (e.g. 2FA OTP or 'yes') to OpenConnect stdin."""
        with self._lock:
            proc = self._proc
            if proc is None or proc.poll() is not None or proc.stdin is None:
                raise RuntimeError("No active OpenConnect process to receive input.")
            if sensitive and text:
                self._active_secrets.append(text)
            stdin = proc.stdin

        stdin.write((text + "\n").encode("utf-8"))
        stdin.flush()
        if sensitive:
            self._emit_output("[oc-gui] Sent hidden response.\n")
        else:
            self._emit_output(f"> {text}\n")

    def _read_loop(self, proc: subprocess.Popen[bytes], elevation: ElevationSpec) -> None:
        stdout = proc.stdout
        try:
            if stdout is not None:
                fd = stdout.fileno()
                while True:
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    text = chunk.decode("utf-8", errors="replace")
                    self._emit_output(text)
                    lower = text.lower()
                    if any(marker in lower for marker in _CONNECTED_MARKERS):
                        if self.state == ConnectionState.CONNECTING:
                            self._set_state(ConnectionState.CONNECTED)
            proc.wait()
        finally:
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            self._cleanup_elevation(elevation)
            with self._lock:
                if self._proc is proc:
                    self._proc = None
                    self._elevation = None
                self._active_secrets.clear()
            self._set_state(ConnectionState.DISCONNECTED)
            self._emit_output(f"[oc-gui] OpenConnect exited (code {proc.returncode}).\n")
            self._on_exit(proc.returncode)

    def _cleanup_elevation(self, elevation: ElevationSpec | None) -> None:
        if elevation is None:
            return
        for path in elevation.cleanup_paths:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass

    def _target_pids(self, proc: subprocess.Popen[bytes]) -> list[int]:
        """Return the exact OpenConnect child PID(s), or proc.pid if running directly."""
        descendants = find_descendant_pids(proc.pid)
        oc_pids = [pid for pid in descendants if _read_proc_comm(pid) == "openconnect"]
        if oc_pids:
            return oc_pids
        if descendants:
            return descendants
        return [proc.pid]

    def _signal_pids(
        self,
        pids: list[int],
        sig: signal.Signals,
        elevation: ElevationSpec | None,
    ) -> bool:
        """Send a signal to target PIDs, falling back to elevation if EPERM."""
        needs_elevation: list[int] = []
        any_sent = False
        for pid in pids:
            try:
                os.kill(pid, sig)
                any_sent = True
            except ProcessLookupError:
                continue
            except PermissionError:
                needs_elevation.append(pid)

        if needs_elevation and elevation and elevation.prefix:
            sig_name = sig.name.replace("SIG", "")
            kill_bin = shutil.which("kill") or "/bin/kill"
            cmd = elevation.prefix + [
                kill_bin,
                f"-{sig_name}",
                *[str(pid) for pid in needs_elevation],
            ]
            env = os.environ.copy()
            env.update(elevation.env_overrides)
            try:
                res = subprocess.run(
                    cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                    timeout=30.0,
                    check=False,
                )
                if res.returncode == 0:
                    any_sent = True
                else:
                    detail = (res.stderr or "").strip() or f"exit {res.returncode}"
                    self._emit_output(
                        f"[oc-gui] Elevated disconnect signal failed: {detail}\n"
                    )
            except (OSError, subprocess.SubprocessError) as exc:
                self._emit_output(
                    f"[oc-gui] Elevated disconnect signal error: {exc}\n"
                )
        return any_sent

    def disconnect(self, timeout: float = 8.0, *, force: bool = False) -> bool:
        """Gracefully disconnect OpenConnect via SIGINT so vpnc-script restores DNS/routes."""
        with self._lock:
            proc = self._proc
            elevation = self._elevation
            if proc is None or proc.poll() is not None:
                self._set_state(ConnectionState.DISCONNECTED)
                return True

        self._set_state(ConnectionState.DISCONNECTING)
        pids = self._target_pids(proc)

        if force:
            self._emit_output(f"[oc-gui] Force-stopping PID(s) {pids} with SIGKILL...\n")
            self._signal_pids(pids, signal.SIGKILL, elevation)
            try:
                proc.wait(timeout=3.0)
                return True
            except subprocess.TimeoutExpired:
                return False

        self._emit_output(
            f"[oc-gui] Sending SIGINT to PID(s) {pids} for graceful disconnect...\n"
        )
        self._signal_pids(pids, signal.SIGINT, elevation)

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                return True
            time.sleep(0.1)

        # Escalate to SIGTERM (still triggers vpnc-script cleanup in OpenConnect)
        if proc.poll() is None:
            pids = self._target_pids(proc)
            self._emit_output(
                f"[oc-gui] Process still running; escalating to SIGTERM on PID(s) {pids}...\n"
            )
            self._signal_pids(pids, signal.SIGTERM, elevation)
            try:
                proc.wait(timeout=4.0)
                return True
            except subprocess.TimeoutExpired:
                self._emit_output(
                    "[oc-gui] OpenConnect did not exit after SIGTERM. "
                    "Click Disconnect again or use Force Stop if needed.\n"
                )
                return False

        return True
