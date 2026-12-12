import unittest

from vaultx.crypto.recovery_key import format_recovery_key, parse_recovery_key
from vaultx.errors import RecoveryKeyFormatError

RAW = bytes(range(32))


class TestRecoveryKey(unittest.TestCase):
    def test_format_shape(self):
        text = format_recovery_key(RAW)
        groups = text.split("-")
        self.assertEqual(len(groups), 11)
        self.assertTrue(all(len(group) == 5 for group in groups))

    def test_round_trip(self):
        text = format_recovery_key(RAW)
        self.assertEqual(parse_recovery_key(text), RAW)

    def test_parsing_is_tolerant_of_case_spaces_and_dashes(self):
        text = format_recovery_key(RAW)
        self.assertEqual(parse_recovery_key(text.lower()), RAW)
        self.assertEqual(parse_recovery_key(text.replace("-", " ")), RAW)
        self.assertEqual(parse_recovery_key(f"  {text}  "), RAW)

    def test_single_changed_character_rejected(self):
        text = format_recovery_key(RAW)
        cleaned = text.replace("-", "")
        for index in range(len(cleaned)):
            with self.subTest(index=index):
                replacement = "A" if cleaned[index] != "A" else "B"
                swapped = cleaned[:index] + replacement + cleaned[index + 1 :]
                with self.assertRaises(RecoveryKeyFormatError):
                    parse_recovery_key(swapped)

    def test_malformed_text_rejected(self):
        for value in ("", "not a key", "AAAA", "1111-2222"):
            with self.subTest(value=value), self.assertRaises(
                RecoveryKeyFormatError
            ):
                parse_recovery_key(value)

    def test_non_string_rejected(self):
        with self.assertRaises(RecoveryKeyFormatError):
            parse_recovery_key(b"bytes")  # type: ignore[arg-type]

    def test_invalid_raw_length_rejected(self):
        with self.assertRaises(RecoveryKeyFormatError):
            format_recovery_key(b"short")


if __name__ == "__main__":
    unittest.main()
