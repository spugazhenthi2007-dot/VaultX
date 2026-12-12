import unittest

from vaultx.core.credential import Credential


class TestCredential(unittest.TestCase):
    def test_valid_credential(self):
        item = Credential(
            service=" GitHub ", password="S3cret!", username=" user ",
            url="https://github.com", category=" Development ",
            tags=[" coding "], notes=" repo ", favorite=True,
        )
        self.assertEqual(item.service, "GitHub")
        self.assertEqual(item.username, "user")
        self.assertEqual(item.tags, ["coding"])

    def test_empty_service_rejected(self):
        with self.assertRaises(ValueError):
            Credential(service="  ", password="secret")

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            Credential(service="GitHub", password=" ")

    def test_invalid_required_field_types_rejected(self):
        with self.assertRaises(ValueError):
            Credential(service=None, password="secret")
        with self.assertRaises(TypeError):
            Credential(service="GitHub", password=123)

    def test_invalid_optional_field_type_rejected(self):
        with self.assertRaises(TypeError):
            Credential(service="GitHub", password="secret", username=123)

    def test_invalid_url_rejected(self):
        for url in ("ftp://example.com", "javascript:alert(1)", "https://", "https://user:pass@example.com"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                Credential(service="GitHub", password="secret", url=url)

    def test_invalid_tags_rejected(self):
        with self.assertRaises(TypeError):
            Credential(service="GitHub", password="secret", tags="coding")
        with self.assertRaises(ValueError):
            Credential(service="GitHub", password="secret", tags=[""])

    def test_invalid_favorite_rejected(self):
        with self.assertRaises(TypeError):
            Credential(service="GitHub", password="secret", favorite=1)

    def test_defaults(self):
        item = Credential(service="GitHub", password="secret")
        self.assertIsNone(item.username)
        self.assertEqual(item.tags, [])
        self.assertFalse(item.favorite)

    def test_to_dict_and_from_dict(self):
        original = Credential(service="Gmail", password="secret", tags=["mail"])
        restored = Credential.from_dict(original.to_dict())
        self.assertEqual(restored, original)

    def test_json_round_trip(self):
        original = Credential(service="HTB", password="secret", favorite=True)
        restored = Credential.from_json(original.to_json())
        self.assertEqual(restored, original)

    def test_unknown_fields_rejected(self):
        with self.assertRaises(ValueError):
            Credential.from_dict({"service": "x", "password": "y", "extra": 1})

    def test_password_omitted_from_repr(self):
        item = Credential(service="Gmail", password="DO_NOT_LEAK")
        self.assertNotIn("DO_NOT_LEAK", repr(item))

    def test_length_limits_enforced(self):
        with self.assertRaises(ValueError):
            Credential(service="s" * 201, password="secret")
        with self.assertRaises(ValueError):
            Credential(service="GitHub", password="secret", username="u" * 201)
        with self.assertRaises(ValueError):
            Credential(
                service="GitHub",
                password="secret",
                url="https://example.com/" + "a" * 2048,
            )
        with self.assertRaises(ValueError):
            Credential(service="GitHub", password="secret", category="c" * 65)
        with self.assertRaises(ValueError):
            Credential(service="GitHub", password="secret", notes="n" * 10_001)

    def test_tag_limits_and_deduplication(self):
        item = Credential(
            service="GitHub",
            password="secret",
            tags=["Work", " work ", "WORK", "Personal"],
        )
        self.assertEqual(item.tags, ["Work", "Personal"])

        with self.assertRaises(ValueError):
            Credential(service="GitHub", password="secret", tags=["t" * 33])
        with self.assertRaises(ValueError):
            Credential(
                service="GitHub",
                password="secret",
                tags=[f"tag{index}" for index in range(21)],
            )

    def test_meta_dict_excludes_secrets(self):
        item = Credential(
            service="GitHub",
            username="user",
            password="secret",
            notes="private note",
            tags=["Code"],
            favorite=True,
        )
        meta = item.to_meta_dict()
        self.assertNotIn("password", meta)
        self.assertNotIn("notes", meta)
        self.assertTrue(meta["has_notes"])
        self.assertEqual(meta["service"], "GitHub")

    def test_secret_dict_contains_secrets(self):
        item = Credential(
            service="GitHub", password="secret", notes="private note"
        )
        secret = item.to_secret_dict()
        self.assertEqual(secret["password"], "secret")
        self.assertEqual(secret["notes"], "private note")
        self.assertIn("password_history", secret)

    def test_from_parts_round_trip(self):
        original = Credential(
            service="GitHub",
            username="user",
            password="secret",
            url="https://github.com",
            category="Development",
            tags=["Code"],
            notes="note",
            favorite=True,
        )
        restored = Credential.from_parts(
            original.to_meta_dict(), original.to_secret_dict()
        )
        self.assertEqual(restored, original)

    def test_from_parts_requires_dictionaries(self):
        with self.assertRaises(TypeError):
            Credential.from_parts([], {})


if __name__ == "__main__":
    unittest.main()
