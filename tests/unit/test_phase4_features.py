import csv
import tempfile
import unittest
from pathlib import Path

from vaultx.core.generator import (
    estimate_entropy_bits,
    generate_passphrase,
    generate_password,
    load_wordlist,
    passphrase_entropy_bits,
    strength_label,
)
from vaultx.core.importer import parse_csv
from vaultx.core.organization import find_duplicates, parse_tags
from vaultx.interfaces.dialogs.recovery_key_dialog import matches_suffix


class TestGeneratorUpgrades(unittest.TestCase):
    def test_exclusions_and_custom_symbols(self):
        for _ in range(50):
            value = generate_password(
                32,
                exclude_ambiguous=True,
                exclude_chars="@",
                symbols="@#$",
            )
            self.assertFalse(set(value) & set("Il1O0o@"))

    def test_empty_selected_class_rejected(self):
        with self.assertRaisesRegex(ValueError, "No characters"):
            generate_password(8, use_upper=False, use_lower=False,
                              use_digits=False, symbols="")

    def test_passphrase_and_entropy(self):
        words = ["alpha", "bravo", "charlie", "delta"]
        value = generate_passphrase(
            3, "_", capitalize=True, include_number=True, wordlist=words
        )
        parts = value.split("_")
        self.assertEqual(len(parts), 4)
        self.assertTrue(parts[-1].isdigit())
        self.assertAlmostEqual(estimate_entropy_bits(10, 62), 59.54, places=1)
        self.assertGreater(passphrase_entropy_bits(6, 7776), 70)
        self.assertEqual(strength_label(80), "Very strong")

    def test_wordlist_formats_and_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "words.txt"
            path.write_text("00001\talpha\nbravo\ncharlie\n", encoding="utf-8")
            self.assertEqual(load_wordlist(path, min_words=3), [
                "alpha", "bravo", "charlie"
            ])


class TestPhase4Helpers(unittest.TestCase):
    def test_tags_duplicates_and_recovery_suffix(self):
        self.assertEqual(parse_tags("a, B,a"), ["a", "B"])
        records = [{"id": 4, "data": {"service": "GitHub", "username": "u"}}]
        self.assertEqual(find_duplicates(records, {"service": "github", "username": "u"}), [4])
        self.assertTrue(matches_suffix("ABCD-1234567890", "1234567890"))
        self.assertFalse(matches_suffix("ABCD-1234567890", "123"))

    def test_csv_preview_skips_invalid_rows(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "import.csv"
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.writer(handle)
                writer.writerow(["name", "username", "password", "tags"])
                writer.writerow(["GitHub", "u", "secret", "a; b"])
                writer.writerow(["", "u", "secret", "a"])
            preview = parse_csv(path)
            self.assertEqual(preview.total, 2)
            self.assertEqual(len(preview.valid), 1)
            self.assertEqual(preview.skipped[0][0], 3)


if __name__ == "__main__":
    unittest.main()
