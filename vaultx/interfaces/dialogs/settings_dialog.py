"""Settings editor dialog."""

from __future__ import annotations

import tkinter as tk
from tkinter import ttk

from vaultx.core.settings import Settings, save_settings


class SettingsDialog(tk.Toplevel):
    def __init__(self, parent, settings: Settings, on_save):
        super().__init__(parent)
        self.title("VaultX settings")
        self.transient(parent)
        self.grab_set()
        self._settings = settings
        self._on_save = on_save
        self._vars: dict[str, tk.StringVar] = {
            name: tk.StringVar(value=str(getattr(settings, name)))
            for name in (
                "auto_lock_minutes",
                "clipboard_clear_seconds",
                "default_password_length",
                "backup_keep_count",
            )
        }
        self._bools: dict[str, tk.BooleanVar] = {
            name: tk.BooleanVar(value=getattr(settings, name))
            for name in (
                "lock_on_minimize",
                "enable_breach_check",
                "auto_backup_on_lock",
                "block_screen_capture",
            )
        }
        row = 0
        for name, variable_text in self._vars.items():
            ttk.Label(self, text=name.replace("_", " ").title()).grid(
                row=row, column=0, sticky="w"
            )
            ttk.Entry(self, textvariable=variable_text).grid(row=row, column=1)
            row += 1
        for name, variable_bool in self._bools.items():
            ttk.Checkbutton(
                self, text=name.replace("_", " ").title(), variable=variable_bool
            ).grid(row=row, column=0, columnspan=2, sticky="w")
            row += 1
        ttk.Button(self, text="Save", command=self._save).grid(row=row, column=1)

    def _save(self):
        values = self._settings.to_dict()
        for name, variable in self._vars.items():
            try:
                values[name] = int(variable.get())
            except ValueError:
                values[name] = getattr(self._settings, name)
        values.update({name: variable.get() for name, variable in self._bools.items()})
        updated = Settings(**values)
        save_settings(updated)
        self._on_save(updated)
        self.destroy()
