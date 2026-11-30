# OpenConnect Linux GUI

A lightweight, dependency-free Linux desktop GUI for [OpenConnect](https://www.infradead.org/openconnect/) VPN.

Originally created by [Satyar Sh](https://github.com/satyarsh/OpenConnect-Linux-GUI), forked and modernized in [jihadismail8/OpenConnect-Linux-GUI](https://github.com/jihadismail8/OpenConnect-Linux-GUI) under GNU GPL v3.

## Features

- **Zero pip dependencies**: Runs directly on Python 3 + `tkinter` (no `tkterminal` or external Python packages required).
- **Persistent connection settings**: Remembers Server/Gateway URL, Protocol, VPN Group/Authgroup, Username, Server Cert Pin, Extra Options, Elevation mode, and toggles across restarts in `~/.config/openconnect-linux-gui/config.json` (with `0600` file permissions).
- **Multiple saved profiles**: Create, switch between, update, and delete multiple VPN profiles cleanly.
- **Secure password storage**: Optionally stores passwords in the Linux system keyring (Secret Service via `secret-tool`, `libsecret` PyGObject, or `python3-keyring`) — **never** written in plaintext to disk, never passed on the command line, and never logged. Gracefully degrades without crashing if no system keyring daemon is available.
- **Safe subprocess & Linux/Wayland elevation**:
  - Executes `openconnect` via argument arrays (`shell=False`), passing passwords only over `stdin` (`--passwd-on-stdin`).
  - Uses Polkit (`pkexec`) by default for native graphical authentication on Wayland and X11, with `sudo -A` and `none` options.
  - Sends `SIGINT` only to its own OpenConnect process on disconnect so `vpnc-script` cleanly restores DNS and routing tables (never `killall -9 openconnect`).
- **Interactive 2FA / certificate prompt bar**: Respond to OTP/2FA challenges or server certificate prompts directly inside the GUI, with an option to mask sensitive prompt input.

## Prerequisites

- Python 3.10+ with Tkinter
- `openconnect` and `vpnc-scripts`
- Polkit (`pkexec`, installed by default on most Linux desktops) or `sudo`
- System keyring (`libsecret-tools` / GNOME Keyring / KWallet) for optional password saving

### Install System Packages

**Ubuntu / Debian:**
```bash
sudo apt install python3-tk openconnect vpnc-scripts libsecret-tools
```

**Fedora:**
```bash
sudo dnf install python3-tkinter openconnect vpnc-script libsecret
```

**Arch Linux:**
```bash
sudo pacman -S tk openconnect vpnc libsecret
```

## Usage

```bash
git clone https://github.com/jihadismail8/OpenConnect-Linux-GUI.git
cd OpenConnect-Linux-GUI
python3 oc-gui.py
```

## Configuration & Credentials

- **Non-secret settings & profiles**: `$XDG_CONFIG_HOME/openconnect-linux-gui/config.json` (defaults to `~/.config/openconnect-linux-gui/config.json`, permissions `0600`).
- **Passwords** (only when **Remember password** is checked): Stored in your system Secret Service keyring under `application=openconnect-linux-gui`.
- Use **Clear Saved Credentials** or **File → Clear All Saved Data...** at any time to remove saved passwords and configuration.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

GNU General Public License v3.0 — see [LICENSE](LICENSE).
