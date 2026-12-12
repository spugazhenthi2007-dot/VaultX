"""Best-effort clipboard copying with conditional timed clearing."""

import sys
import threading

from vaultx.core.clipboard_win import ClipboardError, WindowsSecureClipboard

_clipboard_lock = threading.RLock()
_copy_generation = 0
_current_secret = None
_current_clipboard = None
_last_secure = False


class ClipboardUnavailableError(RuntimeError):
    pass


def secure_clipboard_active() -> bool:
    """Return True when the last resolution used Windows history exclusion."""
    return _last_secure


def _pyperclip_adapter():
    try:
        import pyperclip  # type: ignore[import-untyped]
        return pyperclip
    except ImportError as exc:
        raise ClipboardUnavailableError(
            "Install pyperclip to use clipboard copying."
        ) from exc


def _resolve_clipboard(clipboard):
    global _last_secure
    if clipboard is not None:
        _last_secure = False
        return clipboard
    if sys.platform == "win32":
        try:
            adaptor = WindowsSecureClipboard()
        except (ClipboardError, AttributeError, OSError):
            _last_secure = False
        else:
            _last_secure = True
            return adaptor
    _last_secure = False
    return _pyperclip_adapter()


def clear_current_clipboard_if_unchanged() -> bool:
    """Clear the last VaultX copy if it is still the clipboard contents."""
    global _copy_generation, _current_secret, _current_clipboard
    with _clipboard_lock:
        _copy_generation += 1
        secret = _current_secret
        clipboard = _current_clipboard
        _current_secret = None
        _current_clipboard = None
        if secret is None or clipboard is None:
            return False
        try:
            if clipboard.paste() == secret:
                clipboard.copy("")
                return True
        except Exception:
            return False
        return False


def copy_secret(
    secret: str,
    *,
    timeout_seconds: int = 30,
    clipboard=None,
    timer_factory=None,
):
    """Copy a secret and clear it later if it remains unchanged.

    Clipboard clearing is best-effort: desktop environments do not expose a
    portable atomic compare-and-clear operation. Generation tracking prevents
    older VaultX timers from clearing newer VaultX copies.
    """
    if not isinstance(secret, str) or not secret:
        raise ValueError("Secret must be a non-empty string.")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int):
        raise TypeError("Clipboard timeout must be an integer.")
    if not 1 <= timeout_seconds <= 600:
        raise ValueError("Clipboard timeout must be between 1 and 600 seconds.")

    clipboard = _resolve_clipboard(clipboard)
    if timer_factory is None:
        from threading import Timer
        timer_factory = Timer

    global _copy_generation, _current_secret, _current_clipboard, _last_secure
    with _clipboard_lock:
        _copy_generation += 1
        generation = _copy_generation
        try:
            clipboard.copy(secret)
        except ClipboardError:
            clipboard = _pyperclip_adapter()
            _last_secure = False
            try:
                clipboard.copy(secret)
            except Exception as exc:
                raise ClipboardUnavailableError(
                    "The system clipboard is unavailable."
                ) from exc
        except Exception as exc:
            raise ClipboardUnavailableError(
                "The system clipboard is unavailable."
            ) from exc
        _current_secret = secret
        _current_clipboard = clipboard

    def clear_if_unchanged():
        global _current_secret, _current_clipboard
        with _clipboard_lock:
            if generation != _copy_generation:
                return
            try:
                if clipboard.paste() == secret:
                    clipboard.copy("")
                    _current_secret = None
                    _current_clipboard = None
            except Exception:
                return

    timer = timer_factory(timeout_seconds, clear_if_unchanged)
    if hasattr(timer, "daemon"):
        timer.daemon = True
    timer.start()
    return timer
