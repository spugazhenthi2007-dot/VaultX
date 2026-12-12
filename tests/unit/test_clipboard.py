import unittest

from vaultx.core.clipboard import (
    clear_current_clipboard_if_unchanged,
    copy_secret,
)


class FakeClipboard:
    def __init__(self):
        self.value = ""

    def copy(self, value):
        self.value = value

    def paste(self):
        return self.value


class FakeTimer:
    instances = []

    def __init__(self, seconds, callback):
        self.seconds = seconds
        self.callback = callback
        self.daemon = False
        self.started = False
        self.__class__.instances.append(self)

    def start(self):
        self.started = True

    def fire(self):
        self.callback()


class TestClipboard(unittest.TestCase):
    def setUp(self):
        FakeTimer.instances.clear()
        self.clipboard = FakeClipboard()

    def test_copy_and_schedule_clear(self):
        timer = copy_secret(
            "secret-value", clipboard=self.clipboard,
            timer_factory=FakeTimer, timeout_seconds=10,
        )
        self.assertEqual(self.clipboard.value, "secret-value")
        self.assertTrue(timer.started)
        self.assertTrue(timer.daemon)
        self.assertEqual(timer.seconds, 10)

    def test_timer_clears_unchanged_secret(self):
        timer = copy_secret("secret-value", clipboard=self.clipboard, timer_factory=FakeTimer)
        timer.fire()
        self.assertEqual(self.clipboard.value, "")

    def test_timer_does_not_clear_user_replacement(self):
        timer = copy_secret("secret-value", clipboard=self.clipboard, timer_factory=FakeTimer)
        self.clipboard.copy("user copied something else")
        timer.fire()
        self.assertEqual(self.clipboard.value, "user copied something else")

    def test_old_timer_does_not_clear_newer_vaultx_copy(self):
        old_timer = copy_secret("first", clipboard=self.clipboard, timer_factory=FakeTimer)
        copy_secret("second", clipboard=self.clipboard, timer_factory=FakeTimer)
        old_timer.fire()
        self.assertEqual(self.clipboard.value, "second")

    def test_invalid_secret_and_timeout_rejected(self):
        with self.assertRaises(ValueError):
            copy_secret("", clipboard=self.clipboard, timer_factory=FakeTimer)
        with self.assertRaises(ValueError):
            copy_secret("x", timeout_seconds=0, clipboard=self.clipboard, timer_factory=FakeTimer)

    def test_manual_clear_only_clears_vaultx_value(self):
        copy_secret("vaultx-secret", clipboard=self.clipboard, timer_factory=FakeTimer)
        self.assertTrue(clear_current_clipboard_if_unchanged())
        self.assertEqual(self.clipboard.value, "")

    def test_manual_clear_preserves_replaced_clipboard(self):
        copy_secret("vaultx-secret", clipboard=self.clipboard, timer_factory=FakeTimer)
        self.clipboard.copy("user clipboard value")
        self.assertFalse(clear_current_clipboard_if_unchanged())
        self.assertEqual(self.clipboard.value, "user clipboard value")


if __name__ == "__main__":
    unittest.main()
