import unittest

from cryptography.exceptions import InvalidTag

from vaultx.crypto.record_crypto import (
    META_PURPOSE,
    SECRET_PURPOSE,
    decode_json,
    derive_subkeys,
    encode_json,
    open_sealed,
    pad,
    record_aad,
    seal,
    unpad,
)
from vaultx.errors import VaultIntegrityError

DEK = bytes(range(32))
VAULT_ID = bytes(range(16))


class TestSubKeys(unittest.TestCase):
    def test_subkeys_are_distinct_and_deterministic(self):
        first = derive_subkeys(DEK, VAULT_ID)
        second = derive_subkeys(DEK, VAULT_ID)
        self.assertEqual(first, second)
        self.assertEqual(len(first.meta), 32)
        self.assertEqual(len(first.secret), 32)
        self.assertEqual(len(first.integrity), 32)
        self.assertEqual(len({first.meta, first.secret, first.integrity}), 3)

    def test_different_vault_id_changes_subkeys(self):
        self.assertNotEqual(
            derive_subkeys(DEK, VAULT_ID),
            derive_subkeys(DEK, bytes(reversed(VAULT_ID))),
        )

    def test_invalid_key_material_rejected(self):
        with self.assertRaises(ValueError):
            derive_subkeys(b"short", VAULT_ID)
        with self.assertRaises(ValueError):
            derive_subkeys(DEK, b"short")


class TestPadding(unittest.TestCase):
    def test_round_trip(self):
        for payload in (b"", b"x", b"a" * 200, b"z" * 1000):
            with self.subTest(length=len(payload)):
                padded = pad(payload)
                self.assertEqual(len(padded) % 256, 0)
                self.assertEqual(unpad(padded), payload)

    def test_length_prefix_is_preserved(self):
        self.assertEqual(unpad(pad(b"hello")), b"hello")

    def test_invalid_sizes_rejected(self):
        with self.assertRaises(ValueError):
            unpad(b"\x00\x00")
        with self.assertRaises(ValueError):
            unpad(b"\x00" * 255)

    def test_declared_length_too_large_rejected(self):
        padded = bytearray(pad(b"hi"))
        padded[:4] = (10_000).to_bytes(4, "big")
        with self.assertRaises(ValueError):
            unpad(bytes(padded))

    def test_non_zero_padding_rejected(self):
        padded = bytearray(pad(b"hi"))
        padded[-1] = 1
        with self.assertRaises(ValueError):
            unpad(bytes(padded))

    def test_non_bytes_rejected(self):
        with self.assertRaises(TypeError):
            pad("text")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            unpad("text")  # type: ignore[arg-type]


class TestRecordAad(unittest.TestCase):
    def test_aad_binds_purpose_vault_and_id(self):
        base = record_aad(META_PURPOSE, VAULT_ID, 1)
        self.assertNotEqual(base, record_aad(SECRET_PURPOSE, VAULT_ID, 1))
        self.assertNotEqual(base, record_aad(META_PURPOSE, VAULT_ID, 2))
        self.assertNotEqual(
            base,
            record_aad(META_PURPOSE, bytes(reversed(VAULT_ID)), 1),
        )

    def test_invalid_purpose_rejected(self):
        with self.assertRaises(ValueError):
            record_aad(b"other", VAULT_ID, 1)

    def test_invalid_record_id_rejected(self):
        with self.assertRaises(ValueError):
            record_aad(META_PURPOSE, VAULT_ID, 0)
        with self.assertRaises(TypeError):
            record_aad(META_PURPOSE, VAULT_ID, True)


class TestSealOpen(unittest.TestCase):
    def setUp(self):
        self.keys = derive_subkeys(DEK, VAULT_ID)

    def test_round_trip_meta(self):
        nonce, ciphertext = seal(
            b'{"service":"GitHub"}',
            self.keys.meta,
            META_PURPOSE,
            VAULT_ID,
            1,
        )
        self.assertEqual(
            open_sealed(
                nonce, ciphertext, self.keys.meta, META_PURPOSE, VAULT_ID, 1
            ),
            b'{"service":"GitHub"}',
        )

    def test_purpose_mismatch_rejected(self):
        nonce, ciphertext = seal(
            b"secret", self.keys.secret, SECRET_PURPOSE, VAULT_ID, 1
        )
        with self.assertRaises(InvalidTag):
            open_sealed(
                nonce, ciphertext, self.keys.secret, META_PURPOSE, VAULT_ID, 1
            )

    def test_record_id_mismatch_rejected(self):
        nonce, ciphertext = seal(
            b"secret", self.keys.secret, SECRET_PURPOSE, VAULT_ID, 1
        )
        with self.assertRaises(InvalidTag):
            open_sealed(
                nonce, ciphertext, self.keys.secret, SECRET_PURPOSE, VAULT_ID, 2
            )

    def test_vault_mismatch_rejected(self):
        nonce, ciphertext = seal(
            b"secret", self.keys.secret, SECRET_PURPOSE, VAULT_ID, 1
        )
        with self.assertRaises(InvalidTag):
            open_sealed(
                nonce,
                ciphertext,
                self.keys.secret,
                SECRET_PURPOSE,
                bytes(reversed(VAULT_ID)),
                1,
            )

    def test_tampering_rejected(self):
        nonce, ciphertext = seal(
            b"secret", self.keys.secret, SECRET_PURPOSE, VAULT_ID, 1
        )
        damaged = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        with self.assertRaises(InvalidTag):
            open_sealed(
                nonce, damaged, self.keys.secret, SECRET_PURPOSE, VAULT_ID, 1
            )

    def test_malformed_shapes_rejected(self):
        with self.assertRaises(VaultIntegrityError):
            open_sealed(
                b"short",
                b"x" * 300,
                self.keys.secret,
                SECRET_PURPOSE,
                VAULT_ID,
                1,
            )
        with self.assertRaises(VaultIntegrityError):
            open_sealed(
                b"\x00" * 12,
                b"short",
                self.keys.secret,
                SECRET_PURPOSE,
                VAULT_ID,
                1,
            )


class TestJsonCodec(unittest.TestCase):
    def test_round_trip(self):
        payload = {"service": "GitHub", "tags": ["code"], "favorite": True}
        self.assertEqual(decode_json(encode_json(payload)), payload)

    def test_non_object_json_rejected(self):
        with self.assertRaises(VaultIntegrityError):
            decode_json(b"[1, 2, 3]")

    def test_invalid_json_rejected(self):
        with self.assertRaises(VaultIntegrityError):
            decode_json(b"not json")
        with self.assertRaises(VaultIntegrityError):
            decode_json(b"\xff\xfe")


if __name__ == "__main__":
    unittest.main()
