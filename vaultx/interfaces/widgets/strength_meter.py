"""Small password-strength display widget."""

from __future__ import annotations

from tkinter import ttk

from vaultx.core.password_policy import evaluate_master_password


class StrengthMeter(ttk.Frame):
    def __init__(self, parent, **kwargs):
        super().__init__(parent, **kwargs)
        self._label = ttk.Label(self, text="")
        self._label.pack(anchor="w")

    def update_password(self, password: str) -> None:
        result = evaluate_master_password(password)
        if not password:
            self._label.configure(text="")
            return
        label = ("Weak", "Fair", "Strong", "Very strong", "Very strong")[
            max(0, min(4, result.score))
        ]
        self._label.configure(text=f"{label} — {'; '.join(result.warnings)}")
