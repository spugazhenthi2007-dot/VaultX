import unittest
from unittest.mock import patch

from vaultx.crypto import kdf
from vaultx.crypto.kdf import (
    DEFAULT_PARAMS,
    KdfParams,
    derive_kek,
    generate_salt,
    normalize_password,
)
from vaultx.errors import UnsupportedVaultVersionError

FAST = KdfParams(time_cost=1, memory_kib=64, parallelism=1)


class TestKdfParams(unittest.TestCase):
    def test_default_params_are_release_values(self):
        self.assertEqual(DEFAULT_PARAMS.name, "argon2id")
        self.assertEqual(DEFAULT_PARAMS.time_cost, 3)
        self.assertEqual(DEFAULT_PARAMS.memory_kib, 65536)
        self.assertEqual(DEFAULT_PARAMS.parallelism, 4)

    def test_validate_accepts_fast_test_parameters(self):
        FAST.validate()

    def test_unknown_algorithm_rejected(self):
        with self.assertRaises(UnsupportedVaultVersionError):
            KdfParams(1, 64, 1, name="scrypt").validate()

    def test_out_of_range_parameters_rejected(self):
        for params in (
            KdfParams(0, 64, 1),
            KdfParams(11, 64, 1),
            KdfParams(1, 64, 0),
            KdfParams(1, 64, 17),
            KdfParams(1, 8, 2),
            KdfParams(1, 2_000_000, 1),
        ):
            with self.subTest(params=params), self.assertRaises(
                UnsupportedVaultVersionError
            ):
                params.validate()

    def test_aad_text_is_canonical(self):
        self.assertEqual(FAST.aad_text(), "argon2id:1:64:1")

    def test_is_weaker_than_compares_every_dimension(self):
        stronger = KdfParams(3, 65536, 4)
        self.assertTrue(FAST.is_weaker_than(stronger))
        self.assertFalse(stronger.is_weaker_than(FAST))
        self.assertTrue(KdfParams(3, 65536, 1).is_weaker_than(stronger))
        self.assertTrue(KdfParams(3, 1024, 4).is_weaker_than(stronger))


class TestPasswordNormalization(unittest.TestCase):
    def test_nfkc_normalizes_combining_characters(self):
        self.assertEqual(
            normalize_password("e\u0301"),
            "\u00e9".encode("utf-8"),
        )

    def test_non_string_rejected(self):
        with self.assertRaises(TypeError):
            normalize_password(b"bytes")  # type: ignore[arg-type]


class TestDeriveKek(unittest.TestCase):
    def setUp(self):
        self.salt = bytes(range(16))

    def test_derivation_is_deterministic(self):
        first = derive_kek("correct horse", self.salt, FAST)
        second = derive_kek("correct horse", self.salt, FAST)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)

    def test_different_salt_changes_key(self):
        other = bytes(reversed(self.salt))
        self.assertNotEqual(
            derive_kek("correct horse", self.salt, FAST),
            derive_kek("correct horse", other, FAST),
        )

    def test_different_params_change_key(self):
        self.assertNotEqual(
            derive_kek("correct horse", self.salt, FAST),
            derive_kek(
                "correct horse",
                self.salt,
                KdfParams(time_cost=2, memory_kib=64, parallelism=1),
            ),
        )

    def test_default_params_are_read_at_call_time(self):
        with patch.object(kdf, "DEFAULT_PARAMS", FAST):
            derived = derive_kek("correct horse", self.salt)
        self.assertEqual(derived, derive_kek("correct horse", self.salt, FAST))

    def test_normalization_can_be_disabled(self):
        password = "e\u0301"
        normalized = derive_kek(password, self.salt, FAST)
        raw = derive_kek(password, self.salt, FAST, normalize=False)
        self.assertNotEqual(normalized, raw)

    def test_invalid_salt_rejected(self):
        with self.assertRaises(ValueError):
            derive_kek("correct horse", b"short", FAST)

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            derive_kek("   ", self.salt, FAST)

    def test_generate_salt_is_random_16_bytes(self):
        first = generate_salt()
        second = generate_salt()
        self.assertEqual(len(first), 16)
        self.assertEqual(len(second), 16)
        self.assertNotEqual(first, second)


if __name__ == "__main__":
    unittest.main()
