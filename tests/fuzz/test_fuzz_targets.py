import contextlib
import importlib.util
import tempfile
import unittest
from pathlib import Path

from vaultx.core.credential import Credential
from vaultx.core.generator import generate_password
from vaultx.core.importer import parse_csv
from vaultx.crypto.recovery_key import parse_recovery_key
from vaultx.errors import ImportFormatError, RecoveryKeyFormatError

HYPOTHESIS_AVAILABLE = importlib.util.find_spec("hypothesis") is not None


@unittest.skipUnless(HYPOTHESIS_AVAILABLE, "hypothesis is not installed")
class TestFuzzTargets(unittest.TestCase):
    def test_credential_json_fuzz(self):
        from hypothesis import HealthCheck, given, settings
        from hypothesis import strategies as st

        @settings(
            max_examples=20,
            suppress_health_check=[HealthCheck.too_slow],
            deadline=None,
        )
        @given(st.one_of(st.text(), st.binary(), st.dictionaries(st.text(), st.text())))
        def check(value):
            try:
                if isinstance(value, bytes):
                    value = value.decode("utf-8", errors="replace")
                Credential.from_json(value)
            except (ValueError, TypeError):
                pass

        check()

    def test_recovery_parser_fuzz(self):
        from hypothesis import given, settings
        from hypothesis import strategies as st

        @settings(max_examples=30, deadline=None)
        @given(st.text())
        def check(value):
            with contextlib.suppress(RecoveryKeyFormatError):
                parse_recovery_key(value)

        check()

    def test_password_lengths(self):
        from hypothesis import given, settings
        from hypothesis import strategies as st

        @settings(max_examples=30, deadline=None)
        @given(st.integers(min_value=4, max_value=256))
        def check(length):
            value = generate_password(length)
            self.assertEqual(len(value), length)

        check()

    def test_random_csv_is_rejected_safely(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "random.csv"
            path.write_bytes(b"\x00\xff\x01\x02")
            with self.assertRaises(ImportFormatError):
                parse_csv(path)


if __name__ == "__main__":
    unittest.main()
