import unittest

from vaultx.core.generator import generate_password


class TestPasswordGenerator(unittest.TestCase):
    
    def test_password_length(self):
        password = generate_password(length=20)
        self.assertEqual(len(password), 20)

    def test_uppercase_only(self):
        password = generate_password(
            length=10,
            use_lower=False,
            use_digits=False,
            use_symbols=False
        )
        self.assertTrue(password.isupper())

    def test_digits_only(self):
        password = generate_password(
            length=10,
            use_upper=False,
            use_lower=False,
            use_symbols=False
        )
        self.assertTrue(password.isdigit())

    def test_invalid_length(self):
        with self.assertRaises(ValueError):
            generate_password(length=0)

    def test_no_character_types(self):
        with self.assertRaises(ValueError):
            generate_password(
                use_upper=False,
                use_lower=False,
                use_digits=False,
                use_symbols=False
            )


if __name__ == "__main__":
    unittest.main()
