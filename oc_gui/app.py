"""Tkinter GUI application for OpenConnect Linux GUI."""

from __future__ import annotations

import getpass
from pathlib import Path
import queue
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Any

from . import APP_NAME, __version__
from .keyring_store import KeyringBackend, KeyringError, create_keyring_backend
from .models import (
    AppConfig,
    ConnectionProfile,
    DEFAULT_DRAFT_KEYRING_ID,
    ELEVATION_MODES,
    SUPPORTED_PROTOCOLS,
    new_profile_id,
)
from .runner import ConnectionState, OpenConnectRunner, ValidationError
from .storage import ConfigStorage


_DARK_PALETTE = {
    "bg": "#1e222a",
    "surface": "#282c34",
    "field_bg": "#181b21",
    "fg": "#e6eaf0",
    "muted": "#9aa5b4",
    "accent": "#3b82f6",
    "accent_active": "#2563eb",
    "danger": "#dc2626",
    "danger_active": "#b91c1c",
    "border": "#3b4252",
    "log_bg": "#111318",
    "log_fg": "#d8dee9",
    "status_disconnected": "#64748b",
    "status_connecting": "#d97706",
    "status_connected": "#16a34a",
    "status_disconnecting": "#ea580c",
    "warn": "#f59e0b",
    "ok": "#22c55e",
}

_LIGHT_PALETTE = {
    "bg": "#f3f4f6",
    "surface": "#ffffff",
    "field_bg": "#ffffff",
    "fg": "#111827",
    "muted": "#4b5563",
    "accent": "#2563eb",
    "accent_active": "#1d4ed8",
    "danger": "#dc2626",
    "danger_active": "#b91c1c",
    "border": "#d1d5db",
    "log_bg": "#111827",
    "log_fg": "#e5e7eb",
    "status_disconnected": "#6b7280",
    "status_connecting": "#d97706",
    "status_connected": "#15803d",
    "status_disconnecting": "#c2410c",
    "warn": "#b45309",
    "ok": "#15803d",
}

_NEW_PROFILE_LABEL = "(Unsaved / Custom)"


def _get_username() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "user"


class OpenConnectApp:
    """Main Tkinter controller for OpenConnect Linux GUI."""

    def __init__(
        self,
        root: tk.Tk | None = None,
        *,
        storage: ConfigStorage | None = None,
        keyring: KeyringBackend | None = None,
        runner: OpenConnectRunner | None = None,
        openconnect_bin: str | None = None,
    ) -> None:
        self.root = root if root is not None else tk.Tk()
        self.storage = storage if storage is not None else ConfigStorage()
        self.keyring = keyring if keyring is not None else create_keyring_backend()
        self._openconnect_bin = openconnect_bin

        self._event_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.runner = runner if runner is not None else OpenConnectRunner(
            on_output=lambda text: self._event_queue.put(("output", text)),
            on_state_change=lambda st: self._event_queue.put(("state", st)),
            on_exit=lambda code: self._event_queue.put(("exit", code)),
        )

        self.config, config_warning = self.storage.load()
        self._active_profile_id: str | None = None
        self._closing = False
        self._icon_photo: tk.PhotoImage | None = None

        self._init_variables()
        self._configure_window()
        self._build_menu()
        self._build_ui()
        self._apply_theme(self.config.theme)
        self._refresh_profile_selector()
        self._load_initial_state()
        self._update_password_controls()
        self._update_connection_controls(self.runner.state)

        if config_warning:
            self.append_log(f"[oc-gui] Warning: {config_warning}\n")

        self._check_legacy_database()
        self._poll_events()

    def _init_variables(self) -> None:
        self.profile_selector_var = tk.StringVar(value=_NEW_PROFILE_LABEL)
        self.profile_name_var = tk.StringVar()
        self.server_var = tk.StringVar()
        self.protocol_var = tk.StringVar(value=SUPPORTED_PROTOCOLS[0])
        self.authgroup_var = tk.StringVar()
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.show_password_var = tk.BooleanVar(value=False)

        self.servercert_var = tk.StringVar()
        self.extra_args_var = tk.StringVar()
        self.elevation_var = tk.StringVar(value=self.config.elevation)
        self.no_passwd_var = tk.BooleanVar(value=False)
        self.no_dtls_var = tk.BooleanVar(value=False)

        self.remember_connection_var = tk.BooleanVar(
            value=self.config.remember_connection
        )
        self.remember_password_var = tk.BooleanVar(value=False)

        self.prompt_input_var = tk.StringVar()
        self.hide_prompt_var = tk.BooleanVar(value=False)

    def _configure_window(self) -> None:
        self.root.title(APP_NAME)
        self.root.geometry("680x760")
        self.root.minsize(560, 620)
        self.root.protocol("WM_DELETE_WINDOW", self.on_quit)

        icon_path = Path(__file__).resolve().parent.parent / "ethernet-port-icon.png"
        if icon_path.is_file():
            try:
                self._icon_photo = tk.PhotoImage(file=str(icon_path))
                self.root.iconphoto(True, self._icon_photo)
            except tk.TclError:
                self._icon_photo = None

        self.style = ttk.Style(self.root)
        available_themes = self.style.theme_names()
        if "clam" in available_themes:
            self.style.theme_use("clam")

    def _build_menu(self) -> None:
        menubar = tk.Menu(self.root)
        self.root.config(menu=menubar)

        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="Save Profile", command=self.save_current_profile)
        file_menu.add_command(label="New Profile", command=self.new_profile)
        file_menu.add_separator()
        file_menu.add_command(
            label="Clear Saved Password", command=self.clear_saved_credentials
        )
        file_menu.add_command(
            label="Clear All Saved Data...", command=self.clear_all_saved_data
        )
        file_menu.add_separator()
        file_menu.add_command(label="Exit", command=self.on_quit)
        menubar.add_cascade(label="File", menu=file_menu)

        view_menu = tk.Menu(menubar, tearoff=False)
        view_menu.add_command(label="Dark Theme", command=lambda: self.set_theme("dark"))
        view_menu.add_command(label="Light Theme", command=lambda: self.set_theme("light"))
        view_menu.add_separator()
        view_menu.add_command(label="Clear Log", command=self.clear_log)
        menubar.add_cascade(label="View", menu=view_menu)

        vpn_menu = tk.Menu(menubar, tearoff=False)
        vpn_menu.add_command(label="Connect", command=self.on_connect)
        vpn_menu.add_command(label="Disconnect (Graceful)", command=self.on_disconnect)
        vpn_menu.add_command(label="Force Stop (SIGKILL)", command=self.on_force_stop)
        menubar.add_cascade(label="VPN", menu=vpn_menu)

        help_menu = tk.Menu(menubar, tearoff=False)
        help_menu.add_command(label="About", command=self.show_about)
        menubar.add_cascade(label="Help", menu=help_menu)

    def _build_ui(self) -> None:
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        self.main_frame = ttk.Frame(self.root, padding=14)
        self.main_frame.grid(row=0, column=0, sticky="nsew")
        self.main_frame.columnconfigure(0, weight=1)
        self.main_frame.rowconfigure(5, weight=1)

        # Row 0: Header bar
        header = ttk.Frame(self.main_frame)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        header.columnconfigure(0, weight=1)

        title_box = ttk.Frame(header)
        title_box.grid(row=0, column=0, sticky="w")
        ttk.Label(title_box, text=APP_NAME, style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(
            title_box,
            text=f"Signed in as {_get_username()}",
            style="Muted.TLabel",
        ).grid(row=1, column=0, sticky="w")

        self.status_badge = tk.Label(
            header,
            text="Disconnected",
            font=("TkDefaultFont", 10, "bold"),
            padx=12,
            pady=4,
            relief="flat",
        )
        self.status_badge.grid(row=0, column=1, sticky="e")

        # Row 1: Saved Profiles bar
        profile_frame = ttk.LabelFrame(self.main_frame, text="Profiles", padding=8)
        profile_frame.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        profile_frame.columnconfigure(1, weight=1)

        ttk.Label(profile_frame, text="Profile:").grid(
            row=0, column=0, sticky="w", padx=(0, 8)
        )
        self.profile_combo = ttk.Combobox(
            profile_frame,
            textvariable=self.profile_selector_var,
            state="readonly",
        )
        self.profile_combo.grid(row=0, column=1, sticky="ew", padx=(0, 8))
        self.profile_combo.bind("<<ComboboxSelected>>", self._on_profile_selected)

        btn_bar = ttk.Frame(profile_frame)
        btn_bar.grid(row=0, column=2, sticky="e")
        ttk.Button(btn_bar, text="New", width=6, command=self.new_profile).grid(
            row=0, column=0, padx=(0, 4)
        )
        ttk.Button(
            btn_bar, text="Save", width=6, command=self.save_current_profile
        ).grid(row=0, column=1, padx=(0, 4))
        self.delete_profile_btn = ttk.Button(
            btn_bar, text="Delete", width=7, command=self.delete_current_profile
        )
        self.delete_profile_btn.grid(row=0, column=2)

        # Row 2: Connection Details form
        conn_frame = ttk.LabelFrame(
            self.main_frame, text="Connection Details", padding=10
        )
        conn_frame.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        conn_frame.columnconfigure(1, weight=1)

        ttk.Label(conn_frame, text="Profile Name:").grid(
            row=0, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.profile_name_entry = ttk.Entry(
            conn_frame, textvariable=self.profile_name_var
        )
        self.profile_name_entry.grid(row=0, column=1, columnspan=2, sticky="ew", pady=3)

        ttk.Label(conn_frame, text="Server / Gateway:").grid(
            row=1, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.server_entry = ttk.Entry(conn_frame, textvariable=self.server_var)
        self.server_entry.grid(row=1, column=1, columnspan=2, sticky="ew", pady=3)

        ttk.Label(conn_frame, text="Protocol:").grid(
            row=2, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.protocol_combo = ttk.Combobox(
            conn_frame,
            textvariable=self.protocol_var,
            values=list(SUPPORTED_PROTOCOLS),
            state="readonly",
        )
        self.protocol_combo.grid(row=2, column=1, columnspan=2, sticky="ew", pady=3)

        ttk.Label(conn_frame, text="VPN Group / Authgroup:").grid(
            row=3, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.authgroup_entry = ttk.Entry(conn_frame, textvariable=self.authgroup_var)
        self.authgroup_entry.grid(row=3, column=1, columnspan=2, sticky="ew", pady=3)

        ttk.Label(conn_frame, text="Username:").grid(
            row=4, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.username_entry = ttk.Entry(conn_frame, textvariable=self.username_var)
        self.username_entry.grid(row=4, column=1, columnspan=2, sticky="ew", pady=3)

        ttk.Label(conn_frame, text="Password:").grid(
            row=5, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.password_entry = ttk.Entry(
            conn_frame, textvariable=self.password_var, show="*"
        )
        self.password_entry.grid(row=5, column=1, sticky="ew", pady=3, padx=(0, 6))
        self.show_password_btn = ttk.Checkbutton(
            conn_frame,
            text="Show",
            variable=self.show_password_var,
            command=self._toggle_password_visibility,
        )
        self.show_password_btn.grid(row=5, column=2, sticky="e", pady=3)

        # Advanced options inside Connection Details (compact)
        adv_sep = ttk.Separator(conn_frame, orient="horizontal")
        adv_sep.grid(row=6, column=0, columnspan=3, sticky="ew", pady=(8, 6))

        ttk.Label(conn_frame, text="Server Cert Pin:").grid(
            row=7, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.servercert_entry = ttk.Entry(conn_frame, textvariable=self.servercert_var)
        self.servercert_entry.grid(row=7, column=1, columnspan=2, sticky="ew", pady=3)

        ttk.Label(conn_frame, text="Extra Options:").grid(
            row=8, column=0, sticky="w", padx=(0, 10), pady=3
        )
        self.extra_args_entry = ttk.Entry(conn_frame, textvariable=self.extra_args_var)
        self.extra_args_entry.grid(row=8, column=1, columnspan=2, sticky="ew", pady=3)

        opts_row = ttk.Frame(conn_frame)
        opts_row.grid(row=9, column=0, columnspan=3, sticky="ew", pady=(6, 0))
        ttk.Label(opts_row, text="Elevation:").grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.elevation_combo = ttk.Combobox(
            opts_row,
            textvariable=self.elevation_var,
            values=list(ELEVATION_MODES),
            state="readonly",
            width=10,
        )
        self.elevation_combo.grid(row=0, column=1, sticky="w", padx=(0, 16))
        self.no_passwd_check = ttk.Checkbutton(
            opts_row,
            text="No password (--no-passwd)",
            variable=self.no_passwd_var,
            command=self._update_password_controls,
        )
        self.no_passwd_check.grid(row=0, column=2, sticky="w", padx=(0, 16))
        self.no_dtls_check = ttk.Checkbutton(
            opts_row,
            text="Disable DTLS (--no-dtls)",
            variable=self.no_dtls_var,
        )
        self.no_dtls_check.grid(row=0, column=3, sticky="w")

        # Row 3: Persistence & Keyring controls
        persist_frame = ttk.LabelFrame(
            self.main_frame, text="Remember & Credentials", padding=8
        )
        persist_frame.grid(row=3, column=0, sticky="ew", pady=(0, 10))
        persist_frame.columnconfigure(1, weight=1)

        self.remember_conn_check = ttk.Checkbutton(
            persist_frame,
            text="Remember connection info",
            variable=self.remember_connection_var,
            command=self._on_remember_connection_toggled,
        )
        self.remember_conn_check.grid(row=0, column=0, sticky="w", padx=(0, 14))

        self.remember_pass_check = ttk.Checkbutton(
            persist_frame,
            text="Remember password (system keyring)",
            variable=self.remember_password_var,
            command=self._on_remember_password_toggled,
        )
        self.remember_pass_check.grid(row=0, column=1, sticky="w")

        self.clear_creds_btn = ttk.Button(
            persist_frame,
            text="Clear Saved Credentials",
            command=self.clear_saved_credentials,
        )
        self.clear_creds_btn.grid(row=0, column=2, sticky="e")

        keyring_prefix = "Keyring:" if self.keyring.available else "Keyring unavailable:"
        self.keyring_status_label = ttk.Label(
            persist_frame,
            text=f"{keyring_prefix} {self.keyring.status_message}",
            style="KeyringOk.TLabel" if self.keyring.available else "KeyringWarn.TLabel",
            wraplength=600,
        )
        self.keyring_status_label.grid(
            row=1, column=0, columnspan=3, sticky="w", pady=(6, 0)
        )

        # Row 4: Action buttons
        actions = ttk.Frame(self.main_frame)
        actions.grid(row=4, column=0, sticky="ew", pady=(0, 10))
        actions.columnconfigure(4, weight=1)

        self.connect_btn = ttk.Button(
            actions,
            text="Connect",
            style="Primary.TButton",
            command=self.on_connect,
            width=13,
        )
        self.connect_btn.grid(row=0, column=0, padx=(0, 8))

        self.disconnect_btn = ttk.Button(
            actions,
            text="Disconnect",
            style="Danger.TButton",
            command=self.on_disconnect,
            width=13,
        )
        self.disconnect_btn.grid(row=0, column=1, padx=(0, 8))

        ttk.Button(actions, text="Clear Log", command=self.clear_log, width=10).grid(
            row=0, column=2, padx=(0, 8)
        )

        ttk.Button(actions, text="Quit", command=self.on_quit, width=8).grid(
            row=0, column=5, sticky="e"
        )

        # Row 5: Output log + interactive prompt bar
        log_frame = ttk.LabelFrame(self.main_frame, text="Connection Log", padding=8)
        log_frame.grid(row=5, column=0, sticky="nsew")
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            height=12,
            wrap="word",
            state="disabled",
            font=("TkFixedFont", 9),
            relief="flat",
            borderwidth=1,
        )
        self.log_text.grid(row=0, column=0, sticky="nsew", pady=(0, 6))

        prompt_bar = ttk.Frame(log_frame)
        prompt_bar.grid(row=1, column=0, sticky="ew")
        prompt_bar.columnconfigure(1, weight=1)

        ttk.Label(prompt_bar, text="Interactive Prompt (2FA / Cert):").grid(
            row=0, column=0, sticky="w", padx=(0, 8)
        )
        self.prompt_entry = ttk.Entry(prompt_bar, textvariable=self.prompt_input_var)
        self.prompt_entry.grid(row=0, column=1, sticky="ew", padx=(0, 6))
        self.prompt_entry.bind("<Return>", lambda _e: self.on_send_prompt())

        self.hide_prompt_check = ttk.Checkbutton(
            prompt_bar,
            text="Hide",
            variable=self.hide_prompt_var,
            command=self._toggle_prompt_visibility,
        )
        self.hide_prompt_check.grid(row=0, column=2, padx=(0, 6))

        self.send_prompt_btn = ttk.Button(
            prompt_bar, text="Send", width=8, command=self.on_send_prompt
        )
        self.send_prompt_btn.grid(row=0, column=3)

        # Allow Enter in connection fields to start connecting
        for widget in (
            self.server_entry,
            self.authgroup_entry,
            self.username_entry,
            self.password_entry,
        ):
            widget.bind("<Return>", lambda _e: self.on_connect())

    def _apply_theme(self, theme_name: str) -> None:
        palette = _LIGHT_PALETTE if theme_name == "light" else _DARK_PALETTE
        self._palette = palette
        self.root.configure(bg=palette["bg"])

        self.style.configure(".", background=palette["bg"], foreground=palette["fg"])
        self.style.configure("TFrame", background=palette["bg"])
        self.style.configure(
            "TLabelframe",
            background=palette["bg"],
            foreground=palette["fg"],
            bordercolor=palette["border"],
        )
        self.style.configure(
            "TLabelframe.Label",
            background=palette["bg"],
            foreground=palette["fg"],
            font=("TkDefaultFont", 9, "bold"),
        )
        self.style.configure("TLabel", background=palette["bg"], foreground=palette["fg"])
        self.style.configure(
            "Title.TLabel",
            background=palette["bg"],
            foreground=palette["fg"],
            font=("TkDefaultFont", 13, "bold"),
        )
        self.style.configure(
            "Muted.TLabel",
            background=palette["bg"],
            foreground=palette["muted"],
            font=("TkDefaultFont", 9),
        )
        self.style.configure(
            "KeyringOk.TLabel",
            background=palette["bg"],
            foreground=palette["ok"],
            font=("TkDefaultFont", 8),
        )
        self.style.configure(
            "KeyringWarn.TLabel",
            background=palette["bg"],
            foreground=palette["warn"],
            font=("TkDefaultFont", 8),
        )
        self.style.configure(
            "TCheckbutton",
            background=palette["bg"],
            foreground=palette["fg"],
        )
        self.style.map(
            "TCheckbutton",
            background=[("active", palette["bg"])],
            foreground=[("disabled", palette["muted"])],
        )
        self.style.configure(
            "TEntry",
            fieldbackground=palette["field_bg"],
            foreground=palette["fg"],
            insertcolor=palette["fg"],
            bordercolor=palette["border"],
        )
        self.style.map(
            "TEntry",
            fieldbackground=[("disabled", palette["surface"])],
            foreground=[("disabled", palette["muted"])],
        )
        self.style.configure(
            "TCombobox",
            fieldbackground=palette["field_bg"],
            foreground=palette["fg"],
            background=palette["surface"],
            bordercolor=palette["border"],
            arrowcolor=palette["fg"],
        )
        self.style.map(
            "TCombobox",
            fieldbackground=[("readonly", palette["field_bg"])],
            foreground=[("readonly", palette["fg"])],
            selectbackground=[("readonly", palette["accent"])],
            selectforeground=[("readonly", "#ffffff")],
        )
        self.style.configure(
            "TButton",
            background=palette["surface"],
            foreground=palette["fg"],
            bordercolor=palette["border"],
            padding=(8, 4),
        )
        self.style.map(
            "TButton",
            background=[("active", palette["border"]), ("disabled", palette["surface"])],
            foreground=[("disabled", palette["muted"])],
        )
        self.style.configure(
            "Primary.TButton",
            background=palette["accent"],
            foreground="#ffffff",
            bordercolor=palette["accent"],
            font=("TkDefaultFont", 10, "bold"),
            padding=(10, 5),
        )
        self.style.map(
            "Primary.TButton",
            background=[("active", palette["accent_active"]), ("disabled", palette["border"])],
            foreground=[("disabled", palette["muted"])],
        )
        self.style.configure(
            "Danger.TButton",
            background=palette["danger"],
            foreground="#ffffff",
            bordercolor=palette["danger"],
            font=("TkDefaultFont", 10, "bold"),
            padding=(10, 5),
        )
        self.style.map(
            "Danger.TButton",
            background=[("active", palette["danger_active"]), ("disabled", palette["border"])],
            foreground=[("disabled", palette["muted"])],
        )

        self.log_text.configure(
            bg=palette["log_bg"],
            fg=palette["log_fg"],
            insertbackground=palette["log_fg"],
        )
        self._update_status_badge(self.runner.state)

    def set_theme(self, theme_name: str) -> None:
        self.config.theme = theme_name
        self._apply_theme(theme_name)
        self._save_config_safe()

    def _check_legacy_database(self) -> None:
        candidates = [
            Path.cwd() / "database.db",
            Path(__file__).resolve().parent.parent / "database.db",
        ]
        seen: set[Path] = set()
        for path in candidates:
            resolved = path.resolve()
            if resolved in seen:
                continue
            seen.add(resolved)
            if resolved.is_file():
                self.append_log(
                    f"[oc-gui] Security notice: legacy plaintext file found at {resolved}. "
                    "This version stores settings in ~/.config and passwords in the system keyring; "
                    "consider securely deleting the old database.db file.\n"
                )

    def _profile_labels(self) -> list[str]:
        return [_NEW_PROFILE_LABEL] + [p.display_name for p in self.config.profiles]

    def _refresh_profile_selector(self) -> None:
        labels = self._profile_labels()
        self.profile_combo["values"] = labels
        if self._active_profile_id:
            for idx, profile in enumerate(self.config.profiles, start=1):
                if profile.id == self._active_profile_id:
                    self.profile_combo.current(idx)
                    self.delete_profile_btn.configure(state="normal")
                    return
        self._active_profile_id = None
        self.profile_combo.current(0)
        self.delete_profile_btn.configure(state="disabled")

    def _load_initial_state(self) -> None:
        self.remember_connection_var.set(self.config.remember_connection)
        self.elevation_var.set(self.config.elevation)

        if not self.config.remember_connection:
            self._apply_profile_to_form(
                ConnectionProfile(id=DEFAULT_DRAFT_KEYRING_ID),
                profile_id=None,
                load_password=False,
            )
            return

        if self.config.last_profile_id:
            saved = self.config.get_profile(self.config.last_profile_id)
            if saved is not None:
                self._apply_profile_to_form(saved, profile_id=saved.id, load_password=True)
                self._refresh_profile_selector()
                return

        self._apply_profile_to_form(
            self.config.draft, profile_id=None, load_password=True
        )
        self._refresh_profile_selector()

    def _current_keyring_id(self) -> str:
        return self._active_profile_id or DEFAULT_DRAFT_KEYRING_ID

    def _apply_profile_to_form(
        self,
        profile: ConnectionProfile,
        *,
        profile_id: str | None,
        load_password: bool,
    ) -> None:
        self._active_profile_id = profile_id
        self.profile_name_var.set(profile.name)
        self.server_var.set(profile.server)
        self.protocol_var.set(profile.protocol)
        self.authgroup_var.set(profile.authgroup)
        self.username_var.set(profile.username)
        self.servercert_var.set(profile.servercert)
        self.extra_args_var.set(profile.extra_args)
        self.no_passwd_var.set(profile.no_passwd)
        self.no_dtls_var.set(profile.no_dtls)

        should_remember_pw = bool(profile.remember_password) and self.keyring.available
        self.remember_password_var.set(should_remember_pw)

        password_value = ""
        if load_password and should_remember_pw and not profile.no_passwd:
            key_id = profile_id or profile.id or DEFAULT_DRAFT_KEYRING_ID
            try:
                loaded = self.keyring.get_password(key_id)
                if loaded is not None:
                    password_value = loaded
            except KeyringError as exc:
                self.append_log(
                    f"[oc-gui] Warning: could not read saved password from keyring: {exc}\n"
                )
        self.password_var.set(password_value)
        self._update_password_controls()

    def _collect_form_profile(self, profile_id: str | None = None) -> ConnectionProfile:
        resolved_id = profile_id or self._active_profile_id or DEFAULT_DRAFT_KEYRING_ID
        return ConnectionProfile(
            id=resolved_id,
            name=self.profile_name_var.get(),
            server=self.server_var.get(),
            protocol=self.protocol_var.get(),
            authgroup=self.authgroup_var.get(),
            username=self.username_var.get(),
            servercert=self.servercert_var.get(),
            extra_args=self.extra_args_var.get(),
            no_passwd=self.no_passwd_var.get(),
            no_dtls=self.no_dtls_var.get(),
            remember_password=self.remember_password_var.get() and self.keyring.available,
        )

    def _save_config_safe(self) -> None:
        try:
            self.storage.save(self.config)
        except OSError as exc:
            self.append_log(f"[oc-gui] Error saving configuration: {exc}\n")

    def _sync_password_to_keyring(
        self,
        key_id: str,
        *,
        remember: bool,
        password: str,
        label: str,
        no_passwd: bool,
    ) -> None:
        if not self.keyring.available:
            return
        try:
            if remember and password and not no_passwd:
                self.keyring.store_password(key_id, password, label=label)
            else:
                self.keyring.delete_password(key_id)
        except KeyringError as exc:
            self.append_log(f"[oc-gui] Keyring warning: {exc}\n")

    def persist_current_state(self) -> None:
        """Persist current settings (and password to keyring when enabled)."""
        self.config.remember_connection = self.remember_connection_var.get()
        self.config.elevation = self.elevation_var.get()

        if not self.config.remember_connection:
            self.config.draft = ConnectionProfile(id=DEFAULT_DRAFT_KEYRING_ID)
            self.config.last_profile_id = ""
            self._sync_password_to_keyring(
                DEFAULT_DRAFT_KEYRING_ID,
                remember=False,
                password="",
                label="",
                no_passwd=False,
            )
            self._save_config_safe()
            return

        current = self._collect_form_profile()
        password = self.password_var.get()

        if self._active_profile_id:
            self.config.upsert_profile(current)
            self.config.last_profile_id = current.id
            self._sync_password_to_keyring(
                current.id,
                remember=current.remember_password,
                password=password,
                label=current.display_name,
                no_passwd=current.no_passwd,
            )
        else:
            current.id = DEFAULT_DRAFT_KEYRING_ID
            self.config.draft = current
            self.config.last_profile_id = ""
            self._sync_password_to_keyring(
                DEFAULT_DRAFT_KEYRING_ID,
                remember=current.remember_password,
                password=password,
                label=current.display_name,
                no_passwd=current.no_passwd,
            )

        self._save_config_safe()

    def _on_profile_selected(self, _event: Any = None) -> None:
        idx = self.profile_combo.current()
        if idx <= 0:
            self._apply_profile_to_form(
                self.config.draft, profile_id=None, load_password=True
            )
            self.config.last_profile_id = ""
            self._refresh_profile_selector()
            return

        profile = self.config.profiles[idx - 1]
        self._apply_profile_to_form(profile, profile_id=profile.id, load_password=True)
        self.config.last_profile_id = profile.id
        self._refresh_profile_selector()
        self._save_config_safe()

    def new_profile(self) -> None:
        """Reset form to start a fresh connection profile."""
        self._apply_profile_to_form(
            ConnectionProfile(id=DEFAULT_DRAFT_KEYRING_ID),
            profile_id=None,
            load_password=False,
        )
        self._refresh_profile_selector()
        self.server_entry.focus_set()

    def save_current_profile(self) -> None:
        """Save current fields as a named profile in config (and password in keyring)."""
        server = self.server_var.get().strip()
        if not server:
            messagebox.showwarning(
                APP_NAME, "Enter a Server / Gateway URL before saving a profile."
            )
            return

        profile_id = self._active_profile_id or new_profile_id()
        profile = self._collect_form_profile(profile_id=profile_id)
        if not profile.name:
            profile.name = profile.display_name
            self.profile_name_var.set(profile.name)

        self._active_profile_id = profile.id
        self.config.upsert_profile(profile)
        self.config.last_profile_id = profile.id
        self.config.remember_connection = True
        self.remember_connection_var.set(True)
        self.config.elevation = self.elevation_var.get()

        self._sync_password_to_keyring(
            profile.id,
            remember=profile.remember_password,
            password=self.password_var.get(),
            label=profile.display_name,
            no_passwd=profile.no_passwd,
        )
        self._save_config_safe()
        self._refresh_profile_selector()
        self.append_log(f"[oc-gui] Saved profile '{profile.display_name}'.\n")

    def delete_current_profile(self) -> None:
        """Delete the currently selected named profile and its keyring secret."""
        if not self._active_profile_id:
            return
        profile = self.config.get_profile(self._active_profile_id)
        if profile is None:
            return
        confirmed = messagebox.askyesno(
            APP_NAME,
            f"Delete saved profile '{profile.display_name}' and its stored password?",
        )
        if not confirmed:
            return

        self._sync_password_to_keyring(
            profile.id,
            remember=False,
            password="",
            label="",
            no_passwd=False,
        )
        self.config.remove_profile(profile.id)
        self._save_config_safe()
        self.new_profile()
        self.append_log(f"[oc-gui] Deleted profile '{profile.display_name}'.\n")

    def clear_saved_credentials(self) -> None:
        """Clear saved password for the active profile/draft from keyring and UI."""
        key_id = self._current_keyring_id()
        self.password_var.set("")
        self.remember_password_var.set(False)
        self._sync_password_to_keyring(
            key_id,
            remember=False,
            password="",
            label="",
            no_passwd=False,
        )
        if self._active_profile_id:
            profile = self.config.get_profile(self._active_profile_id)
            if profile is not None:
                profile.remember_password = False
        else:
            self.config.draft.remember_password = False
        self._save_config_safe()
        self.append_log("[oc-gui] Cleared saved password for current connection.\n")

    def clear_all_saved_data(self) -> None:
        """Remove all saved profiles, settings, and keyring passwords."""
        confirmed = messagebox.askyesno(
            APP_NAME,
            "Clear ALL saved profiles, remembered connection fields, and stored passwords?",
        )
        if not confirmed:
            return

        self.keyring.clear_all(self.config.all_keyring_ids())
        self.storage.clear()
        self.config = AppConfig(theme=self.config.theme)
        self.new_profile()
        self.remember_connection_var.set(True)
        self.remember_password_var.set(False)
        self.append_log("[oc-gui] Cleared all saved profiles and credentials.\n")

    def _on_remember_connection_toggled(self) -> None:
        self.persist_current_state()

    def _on_remember_password_toggled(self) -> None:
        if self.remember_password_var.get() and not self.keyring.available:
            self.remember_password_var.set(False)
            messagebox.showwarning(
                APP_NAME,
                "System keyring is unavailable in this environment.\n\n"
                f"{self.keyring.status_message}\n\n"
                "For security, passwords are never written to plain-text files.",
            )
            return
        if not self.remember_password_var.get():
            self._sync_password_to_keyring(
                self._current_keyring_id(),
                remember=False,
                password="",
                label="",
                no_passwd=False,
            )

    def _toggle_password_visibility(self) -> None:
        self.password_entry.configure(
            show="" if self.show_password_var.get() else "*"
        )

    def _toggle_prompt_visibility(self) -> None:
        self.prompt_entry.configure(show="*" if self.hide_prompt_var.get() else "")

    def _update_password_controls(self) -> None:
        no_pw = self.no_passwd_var.get()
        entry_state = "disabled" if no_pw else "normal"
        self.password_entry.configure(state=entry_state)
        self.show_password_btn.configure(state=entry_state)
        if no_pw or not self.keyring.available:
            if no_pw:
                self.remember_password_var.set(False)
            self.remember_pass_check.configure(state="disabled")
        else:
            self.remember_pass_check.configure(state="normal")

    def _update_status_badge(self, state: ConnectionState) -> None:
        palette = getattr(self, "_palette", _DARK_PALETTE)
        mapping = {
            ConnectionState.DISCONNECTED: ("Disconnected", palette["status_disconnected"]),
            ConnectionState.CONNECTING: ("Connecting...", palette["status_connecting"]),
            ConnectionState.CONNECTED: ("Connected", palette["status_connected"]),
            ConnectionState.DISCONNECTING: (
                "Disconnecting...",
                palette["status_disconnecting"],
            ),
        }
        label, bg = mapping[state]
        self.status_badge.configure(text=label, bg=bg, fg="#ffffff")

    def _update_connection_controls(self, state: ConnectionState) -> None:
        self._update_status_badge(state)
        active = state != ConnectionState.DISCONNECTED
        self.connect_btn.configure(state="disabled" if active else "normal")
        self.disconnect_btn.configure(state="normal" if active else "disabled")
        prompt_state = "normal" if active else "disabled"
        self.prompt_entry.configure(state=prompt_state)
        self.send_prompt_btn.configure(state=prompt_state)

    def append_log(self, text: str) -> None:
        self.log_text.configure(state="normal")
        self.log_text.insert("end", text)
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def clear_log(self) -> None:
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def on_connect(self) -> None:
        if self.runner.is_running:
            return

        profile = self._collect_form_profile()
        password = "" if profile.no_passwd else self.password_var.get()

        try:
            # Validate before persisting or launching
            from .runner import validate_profile_for_connect

            validate_profile_for_connect(profile)
        except ValidationError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return

        self.persist_current_state()

        try:
            self.runner.connect(
                profile,
                password=password,
                elevation_mode=self.elevation_var.get(),
                openconnect_bin=self._openconnect_bin,
            )
        except (ValidationError, FileNotFoundError, RuntimeError, OSError) as exc:
            messagebox.showerror(APP_NAME, str(exc))
            self.append_log(f"[oc-gui] Failed to start OpenConnect: {exc}\n")

    def on_disconnect(self) -> None:
        if not self.runner.is_running:
            return
        if self.runner.state == ConnectionState.DISCONNECTING:
            if messagebox.askyesno(
                APP_NAME,
                "Graceful disconnect is still waiting. Force stop OpenConnect with SIGKILL?",
            ):
                self.on_force_stop()
            return

        threading.Thread(
            target=self.runner.disconnect,
            daemon=True,
            name="openconnect-disconnect",
        ).start()

    def on_force_stop(self) -> None:
        if not self.runner.is_running:
            return
        threading.Thread(
            target=lambda: self.runner.disconnect(force=True),
            daemon=True,
            name="openconnect-force-stop",
        ).start()

    def on_send_prompt(self) -> None:
        if not self.runner.is_running:
            return
        text = self.prompt_input_var.get()
        sensitive = self.hide_prompt_var.get()
        self.prompt_input_var.set("")
        try:
            self.runner.send_input(text, sensitive=sensitive)
        except (RuntimeError, OSError) as exc:
            self.append_log(f"[oc-gui] Failed sending input: {exc}\n")

    def show_about(self) -> None:
        messagebox.showinfo(
            f"About {APP_NAME}",
            f"{APP_NAME} v{__version__}\n\n"
            "Originally created by Satyar Sh (github.com/satyarsh/OpenConnect-Linux-GUI).\n"
            "Improved fork by Jihad Ismail (github.com/jihadismail8/OpenConnect-Linux-GUI).\n\n"
            "Licensed under GNU GPL v3. Comes with ABSOLUTELY NO WARRANTY.",
        )

    def on_quit(self) -> None:
        if self._closing:
            return
        if self.runner.is_running:
            confirmed = messagebox.askyesno(
                APP_NAME,
                "An OpenConnect VPN connection is active.\n"
                "Disconnect cleanly and quit?",
            )
            if not confirmed:
                return
            self._closing = True
            self.persist_current_state()

            def _shutdown_and_close() -> None:
                self.runner.disconnect(timeout=6.0)
                self._event_queue.put(("destroy", None))

            threading.Thread(
                target=_shutdown_and_close, daemon=True, name="openconnect-quit"
            ).start()
            return

        self._closing = True
        self.persist_current_state()
        self.root.destroy()

    def _poll_events(self) -> None:
        try:
            while True:
                event_type, payload = self._event_queue.get_nowait()
                if event_type == "output":
                    self.append_log(payload)
                elif event_type == "state":
                    self._update_connection_controls(payload)
                elif event_type == "exit":
                    self._update_connection_controls(ConnectionState.DISCONNECTED)
                elif event_type == "destroy":
                    self.root.destroy()
                    return
        except queue.Empty:
            pass

        if not self._closing or self.runner.is_running:
            self.root.after(50, self._poll_events)

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    app = OpenConnectApp()
    app.run()
