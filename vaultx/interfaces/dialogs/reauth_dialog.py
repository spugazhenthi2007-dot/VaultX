"""Shared re-authentication dialog helpers."""

from __future__ import annotations


def clear_entry(entry) -> None:
    """Clear a Tk Entry holding a password."""
    entry.delete(0, "end")


def ask_master_password(parent):
    from tkinter import simpledialog

    value = simpledialog.askstring(
        "Verify master password",
        "Enter your master password:",
        show="*",
        parent=parent,
    )
    return value
