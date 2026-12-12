
import string
import unittest

from vaultx.core.credential import Credential


class TestCredentialGenerator(unittest.TestCase):

    def test_create_with_generated_password(self):
        credential = Credential.with_generated_password(
            "GitHub",
            username="pugazh",
            length=24,
        )

        self.assertEqual(credential.service, "GitHub")
        self.assertEqual(len(credential.password), 24)

    def test_generated_password_contains_selected_categories(self):
        credential = Credential.with_generated_password(
            "GitHub",
            length=20,
        )

        password = credential.password

        self.assertTrue(any(c in string.ascii_uppercase for c in password))
        self.assertTrue(any(c in string.ascii_lowercase for c in password))
        self.assertTrue(any(c in string.digits for c in password))
        self.assertTrue(any(c in string.punctuation for c in password))

    def test_generate_password_without_symbols(self):
        credential = Credential.with_generated_password(
            "Google",
            length=20,
            use_symbols=False,
        )

        self.assertFalse(
            any(c in string.punctuation for c in credential.password)
        )

    def test_regenerate_password(self):
        credential = Credential(
            service="GitHub",
            username="pugazh",
            password="OldPassword123!",
        )

        generated = credential.regenerate_password(length=32)

        self.assertEqual(credential.password, generated)
        self.assertEqual(len(generated), 32)

    def test_regenerated_password_preserves_metadata(self):
        credential = Credential(
            service="GitHub",
            username="pugazh",
            password="OldPassword123!",
            category="Development",
            tags=["Coding"],
        )

        credential.regenerate_password(length=24)

        self.assertEqual(credential.service, "GitHub")
        self.assertEqual(credential.category, "Development")
        self.assertEqual(credential.tags, ["Coding"])

    def test_invalid_generator_options_are_rejected(self):
        with self.assertRaises(ValueError):
            Credential.with_generated_password(
                "GitHub",
                length=2,
            )


if __name__ == "__main__":
    unittest.main()
