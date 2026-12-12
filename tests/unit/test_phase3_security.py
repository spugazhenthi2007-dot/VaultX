import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.core.audit import log_event
from vaultx.core.autolock import should_autolock
from vaultx.core.clipboard_win import ClipboardError, WindowsSecureClipboard
from vaultx.core.password_policy import evaluate_master_password
from vaultx.core.settings import Settings, load_settings, save_settings
from vaultx.core.throttle import DELAYS, delay_for_attempt


class TestSettings(unittest.TestCase):
    def test_defaults_and_round_trip(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            self.assertEqual(load_settings(path), Settings())
            expected = Settings(auto_lock_minutes=120, last_backup_counter=9)
            save_settings(expected, path)
            self.assertEqual(load_settings(path), expected)
            self.assertFalse(path.with_suffix(".json.tmp").exists())

    def test_invalid_values_are_individual(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "settings.json"
            path.write_text(
                json.dumps(
                    {
                        "auto_lock_minutes": 999,
                        "clipboard_clear_seconds": "bad",
                        "unknown": "ignored",
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_settings(path)
            self.assertEqual(loaded.auto_lock_minutes, 120)
            self.assertEqual(loaded.clipboard_clear_seconds, 30)


class TestPasswordPolicy(unittest.TestCase):
    def test_strength_and_length(self):
        self.assertFalse(evaluate_master_password("short").ok)
        self.assertFalse(evaluate_master_password("passwordpassword").ok)
        self.assertTrue(
            evaluate_master_password("correct horse battery staple").ok
        )
        self.assertFalse(evaluate_master_password(" " * 20).ok)

    def test_long_input_is_bounded(self):
        result = evaluate_master_password("A9!a" * 2500)
        self.assertFalse(result.ok)

    def test_fallback_without_zxcvbn(self):
        with patch(
            "vaultx.core.password_policy._load_zxcvbn", return_value=None
        ):
            self.assertTrue(
                evaluate_master_password("correct horse battery staple").ok
            )


class TestPhase3SmallControls(unittest.TestCase):
    def test_autolock_boundary_and_delays(self):
        self.assertFalse(should_autolock(4.9, 5))
        self.assertTrue(should_autolock(5, 5))
        self.assertEqual(delay_for_attempt(3), DELAYS[3])
        self.assertEqual(delay_for_attempt(99), 300)

    def test_event_requires_enum(self):
        with self.assertRaises(TypeError):
            log_event("free text")  # type: ignore[arg-type]

    @unittest.skipIf(__import__("sys").platform == "win32", "Windows only")
    def test_windows_clipboard_rejects_other_platforms(self):
        with self.assertRaises(ClipboardError):
            WindowsSecureClipboard()


if __name__ == "__main__":
    unittest.main()
