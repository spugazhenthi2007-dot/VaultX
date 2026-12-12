"""Best-effort Windows screen-capture exclusion."""

from __future__ import annotations

import ctypes
import sys

WDA_EXCLUDEFROMCAPTURE = 0x00000011


def top_level_handle(hwnd: int) -> int | None:
    """Return the real top-level Windows handle for a Tk child handle."""
    if (
        sys.platform != "win32"
        or isinstance(hwnd, bool)
        or not isinstance(hwnd, int)
        or hwnd <= 0
    ):
        return None
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetParent.argtypes = [ctypes.c_void_p]
        user32.GetParent.restype = ctypes.c_void_p
        result = user32.GetParent(hwnd)
        return int(result or hwnd)
    except (AttributeError, OSError, TypeError, ValueError):
        return None


def set_capture_excluded(hwnd: int, enabled: bool) -> bool:
    """Exclude a top-level window from capture, returning False on failure."""
    if (
        sys.platform != "win32"
        or isinstance(hwnd, bool)
        or not isinstance(hwnd, int)
        or hwnd <= 0
        or not isinstance(enabled, bool)
    ):
        return False
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.SetWindowDisplayAffinity.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint,
        ]
        user32.SetWindowDisplayAffinity.restype = ctypes.c_int
        affinity = WDA_EXCLUDEFROMCAPTURE if enabled else 0
        return bool(user32.SetWindowDisplayAffinity(hwnd, affinity))
    except (AttributeError, OSError):
        return False
