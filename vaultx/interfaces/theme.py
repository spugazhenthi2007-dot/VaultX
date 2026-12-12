"""Consistent ttk styling."""

from __future__ import annotations

import sys
import tkinter as tk
from tkinter import ttk


def apply_theme(root: tk.Misc) -> ttk.Style:
    style = ttk.Style(root)
    preferred = "vista" if sys.platform == "win32" else "clam"
    if preferred in style.theme_names():
        style.theme_use(preferred)
    style.configure(".", padding=8, font=("Segoe UI", 10))
    style.configure("Error.TLabel", foreground="#b00020")
    style.configure("Secret.TEntry", font=("Consolas", 10))
    return style
