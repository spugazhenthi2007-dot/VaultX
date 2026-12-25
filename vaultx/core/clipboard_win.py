"""Windows clipboard access that excludes copied secrets from history sync.

The module is importable everywhere, but :class:`WindowsSecureClipboard` only
becomes usable on Windows. Every native function used here declares an explicit
``argtypes``/``restype`` so 64-bit handles are never truncated.
"""

from __future__ import annotations

import ctypes
import struct
import sys
import time
from typing import Any

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002
_OPEN_RETRIES = 10
_OPEN_RETRY_DELAY = 0.02

_EXCLUDE_FORMAT = "ExcludeClipboardContentFromMonitorProcessing"
_HISTORY_FORMAT = "CanIncludeInClipboardHistory"
_CLOUD_FORMAT = "CanUploadToCloudClipboard"


class ClipboardError(RuntimeError):
    """The secure Windows clipboard operation failed."""


class WindowsSecureClipboard:
    """A ``copy``/``paste`` adapter that opts out of clipboard history/sync."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise ClipboardError(
                "Secure clipboard access is only available on Windows."
            )
        # ctypes loads these libraries dynamically. Any is intentional here:
        # the function attributes (argtypes/restype) are attached at runtime.
        self._user32: Any = ctypes.WinDLL("user32", use_last_error=True)
        self._kernel32: Any = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure(self._user32, self._kernel32)

    @staticmethod
    def _configure(user32: Any, kernel32: Any) -> None:
        handle = ctypes.c_void_p
        user32.OpenClipboard.argtypes = [handle]
        user32.OpenClipboard.restype = ctypes.c_int
        user32.EmptyClipboard.argtypes = []
        user32.EmptyClipboard.restype = ctypes.c_int
        user32.SetClipboardData.argtypes = [ctypes.c_uint, handle]
        user32.SetClipboardData.restype = handle
        user32.GetClipboardData.argtypes = [ctypes.c_uint]
        user32.GetClipboardData.restype = handle
        user32.CloseClipboard.argtypes = []
        user32.CloseClipboard.restype = ctypes.c_int
        user32.RegisterClipboardFormatW.argtypes = [ctypes.c_wchar_p]
        user32.RegisterClipboardFormatW.restype = ctypes.c_uint
        kernel32.GlobalAlloc.argtypes = [ctypes.c_uint, ctypes.c_size_t]
        kernel32.GlobalAlloc.restype = handle
        kernel32.GlobalLock.argtypes = [handle]
        kernel32.GlobalLock.restype = ctypes.c_void_p
        kernel32.GlobalUnlock.argtypes = [handle]
        kernel32.GlobalUnlock.restype = ctypes.c_int
        kernel32.GlobalFree.argtypes = [handle]
        kernel32.GlobalFree.restype = handle

    def _open(self) -> bool:
        for _attempt in range(_OPEN_RETRIES):
            if self._user32.OpenClipboard(None):
                return True
            time.sleep(_OPEN_RETRY_DELAY)
        return False

    def _global_copy(self, payload: bytes) -> int:
        handle = self._kernel32.GlobalAlloc(GMEM_MOVEABLE, len(payload))
        if not handle:
            raise ClipboardError("Unable to allocate clipboard memory.")
        pointer = self._kernel32.GlobalLock(handle)
        if not pointer:
            self._kernel32.GlobalFree(handle)
            raise ClipboardError("Unable to lock clipboard memory.")
        try:
            ctypes.memmove(pointer, payload, len(payload))
        finally:
            self._kernel32.GlobalUnlock(handle)
        return handle

    def _set_data(self, fmt: int, payload: bytes) -> None:
        handle = self._global_copy(payload)
        if not self._user32.SetClipboardData(fmt, handle):
            self._kernel32.GlobalFree(handle)
            raise ClipboardError("Unable to set clipboard data.")

    def _set_marker(self, name: str, payload: bytes) -> None:
        fmt = self._user32.RegisterClipboardFormatW(name)
        if not fmt:
            raise ClipboardError("Unable to register clipboard format.")
        self._set_data(fmt, payload)

    def copy(self, text: str) -> None:
        """Copy ``text``; an empty string only empties the clipboard."""
        if not isinstance(text, str):
            raise ClipboardError("Clipboard text must be a string.")
        if not self._open():
            raise ClipboardError("The system clipboard is unavailable.")
        try:
            if not self._user32.EmptyClipboard():
                raise ClipboardError("Unable to empty the clipboard.")
            if text == "":
                return
            encoded = text.encode("utf-16-le") + b"\\x00\\x00"
            self._set_data(CF_UNICODETEXT, encoded)
            self._set_marker(_EXCLUDE_FORMAT, b"\\x00")
            self._set_marker(_HISTORY_FORMAT, struct.pack("<I", 0))
            self._set_marker(_CLOUD_FORMAT, struct.pack("<I", 0))
        finally:
            self._user32.CloseClipboard()

    def paste(self) -> str:
        """Return the current clipboard text, or ``""`` when there is none."""
        if not self._open():
            raise ClipboardError("The system clipboard is unavailable.")
        try:
            handle = self._user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return ""
            pointer = self._kernel32.GlobalLock(handle)
            if not pointer:
                raise ClipboardError("Unable to lock clipboard memory.")
            try:
                return ctypes.wstring_at(pointer)
            finally:
                self._kernel32.GlobalUnlock(handle)
        finally:
            self._user32.CloseClipboard()
