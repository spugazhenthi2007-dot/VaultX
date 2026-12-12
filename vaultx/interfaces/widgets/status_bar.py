"""Status bar with a bounded live countdown."""

from __future__ import annotations

import time
from tkinter import ttk


class StatusBar(ttk.Label):
    def __init__(self, parent, **kwargs):
        self._after_id = None
        self._deadline = 0.0
        super().__init__(parent, anchor="w", **kwargs)

    def show(self, message: str, *, seconds: int | None = None) -> None:
        if self._after_id is not None:
            self.after_cancel(self._after_id)
            self._after_id = None
        self._deadline = 0.0
        self.configure(text=message)
        if seconds is not None and seconds > 0:
            self._deadline = time.monotonic() + seconds
            self._after_id = self.after(1000, self._tick)

    def _tick(self):
        remaining = max(0, int(self._deadline - time.monotonic()))
        if remaining <= 0:
            self.configure(text="")
            self._after_id = None
            return
        self.configure(text=f"Clipboard clears in {remaining} s")
        self._after_id = self.after(1000, self._tick)
