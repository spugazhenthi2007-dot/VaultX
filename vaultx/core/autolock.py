"""Pure auto-lock decisions kept independent of Tk for testability."""

from __future__ import annotations

import ctypes
import sys


def should_autolock(idle_seconds: float, limit_seconds: float) -> bool:
    """Return True once the idle time reaches the configured limit."""
    if limit_seconds <= 0:
        return False
    return idle_seconds >= limit_seconds


def seconds_until_lock(idle_seconds: float, limit_seconds: float) -> float:
    """Return the non-negative number of seconds before the auto-lock."""
    remaining = limit_seconds - idle_seconds
    return remaining if remaining > 0 else 0.0


def workstation_is_locked() -> bool:
    """Best-effort Windows workstation-lock detection.

    A failure to query the desktop is treated as locked, which is the safer
    behavior. Non-Windows platforms return ``False``.
    """
    if sys.platform != "win32":
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        handle_type = ctypes.c_void_p
        user32.OpenInputDesktop.argtypes = [
            ctypes.c_uint,
            ctypes.c_int,
            ctypes.c_uint,
        ]
        user32.OpenInputDesktop.restype = handle_type
        user32.CloseDesktop.argtypes = [handle_type]
        user32.CloseDesktop.restype = ctypes.c_int
        handle = user32.OpenInputDesktop(0, False, 0x0100)
        if not handle:
            return True
        try:
            return False
        finally:
            user32.CloseDesktop(handle)
    except Exception:
        return True
