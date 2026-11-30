#!/usr/bin/env python3
"""OpenConnect Linux GUI entrypoint.

Originally created by Satyar Sh (https://github.com/satyarsh/OpenConnect-Linux-GUI).
Modified and improved in 2026 under GNU GPL v3.
"""

from __future__ import annotations

import argparse
import sys

from oc_gui import APP_NAME, __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="oc-gui.py",
        description=f"{APP_NAME} — Desktop GUI for OpenConnect VPN on Linux.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{APP_NAME} {__version__}",
    )
    parser.parse_args(argv)

    from oc_gui.app import main as run_gui

    run_gui()
    return 0


if __name__ == "__main__":
    sys.exit(main())
