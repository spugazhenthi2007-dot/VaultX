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


if __name__ == "__main__":
    unittest.main()
