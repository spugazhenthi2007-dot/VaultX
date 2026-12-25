"""Launch the local VaultX desktop password vault."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from tkinter import TclError, Tk

from vaultx import __version__
from vaultx.core.audit import configure_logging
from vaultx.core.instance_lock import acquire, release
from vaultx.interfaces.app import VaultXApp
from vaultx.interfaces.theme import apply_theme
from vaultx.storage import database


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="vaultx")
    parser.add_argument(
        "--data-dir",
        type=Path,
        help="use a specific VaultX data directory",
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="print the VaultX version",
    )
    return parser


def _configure_data_dir(data_dir: Path | None) -> Path:
    if data_dir is None:
        return Path(database.DATABASE_PATH).parent
    resolved = data_dir.expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        resolved.chmod(0o700)
    database.DATABASE_PATH = resolved / "vaultx.db"
    return resolved


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.version:
        print(__version__)
        return 0
    data_dir = _configure_data_dir(args.data_dir)
    configure_logging(data_dir)
    if not acquire():
        raise SystemExit("VaultX is already running.")
    try:
        root = Tk()
    except TclError as exc:
        release()
        raise RuntimeError(
            "VaultX requires an interactive desktop with Tkinter available."
        ) from exc
    try:
        if __import__("sys").platform == "win32":
            try:
                import ctypes

                # Access the Windows-only loader dynamically so static type
                # checkers can also analyze this module on Linux.
                windows_loader = ctypes.__dict__.get("windll")
                if windows_loader is not None:
                    windows_loader.shcore.SetProcessDpiAwareness(1)
            except (AttributeError, OSError):
                pass
        root.title("VaultX")
        root.minsize(760, 560)
        apply_theme(root)
        VaultXApp(root)
        root.mainloop()
    finally:
        release()
    return 0


if __name__ == "__main__":
    main()
