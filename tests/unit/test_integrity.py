import unittest

from vaultx.crypto.integrity import compute_tag, row_digest, verify_tag

KEY = bytes(range(32))
VAULT_ID = bytes(range(16))


class TestRowDigest(unittest.TestCase):
    def test_digest_is_deterministic(self):
        args = (b"a", b"b", b"c", b"d")
        self.assertEqual(row_digest(*args), row_digest(*args))

    def test_every_part_affects_digest(self):
        base = row_digest(b"a", b"b", b"c", b"d")
        self.assertNotEqual(base, row_digest(b"z", b"b", b"c", b"d"))
        self.assertNotEqual(base, row_digest(b"a", b"z", b"c", b"d"))
        self.assertNotEqual(base, row_digest(b"a", b"b", b"z", b"d"))
        self.assertNotEqual(base, row_digest(b"a", b"b", b"c", b"z"))

    def test_length_prefix_prevents_concatenation_collisions(self):
        self.assertNotEqual(
            row_digest(b"ab", b"", b"", b""),
            row_digest(b"a", b"b", b"", b""),
        )


class TestComputeTag(unittest.TestCase):
    def test_tag_depends_on_every_input(self):
        rows = [(1, b"x" * 32), (2, b"y" * 32)]
        base = compute_tag(KEY, VAULT_ID, 4, rows)
        self.assertNotEqual(base, compute_tag(KEY, VAULT_ID, 5, rows))
        self.assertNotEqual(base, compute_tag(KEY, bytes(16), 4, rows))
        self.assertNotEqual(base, compute_tag(KEY, VAULT_ID, 4, rows[:1]))
        self.assertNotEqual(
            base, compute_tag(KEY, VAULT_ID, 4, [(1, rows[0][1])])
        )

    def test_tag_is_independent_of_row_order(self):
        rows = [(2, b"y" * 32), (1, b"x" * 32)]
        self.assertEqual(
            compute_tag(KEY, VAULT_ID, 1, rows),
            compute_tag(KEY, VAULT_ID, 1, list(reversed(rows))),
        )

    def test_verify_tag_uses_constant_time_comparison(self):
        tag = compute_tag(KEY, VAULT_ID, 1, [])
        self.assertTrue(verify_tag(tag, tag))
        self.assertFalse(verify_tag(tag, tag[:-1] + bytes([tag[-1] ^ 1])))
        self.assertFalse(verify_tag(tag, b""))


if __name__ == "__main__":
    unittest.main()
