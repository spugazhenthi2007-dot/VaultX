import unittest

from vaultx.core.totp import hotp, parse_otpauth_uri, totp


class TestTotp(unittest.TestCase):
    def test_rfc4226_vectors(self):
        secret = b"12345678901234567890"
        expected = (
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489",
        )
        for counter, value in enumerate(expected):
            self.assertEqual(hotp(secret, counter), value)

    def test_rfc6238_sha1_vectors(self):
        secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" #gitleaks:allow
        expected = {
            59: "94287082",
            1111111109: "07081804",
            1111111111: "14050471",
            1234567890: "89005924",
            2000000000: "69279037",
            20000000000: "65353130",
        }
        for timestamp, value in expected.items():
            self.assertEqual(totp(secret, timestamp, digits=8), value)

    def test_otpauth_parser(self):
        result = parse_otpauth_uri(
            "otpauth://totp/Example:user?secret=JBSWY3DPEHPK3PXP"
            "&issuer=Example&digits=6&period=30"
        )
        self.assertEqual(result["digits"], 6)
        self.assertEqual(result["period"], 30)


if __name__ == "__main__":
    unittest.main()
