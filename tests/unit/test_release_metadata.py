import subprocess
import sys
import unittest

import vaultx


class TestReleaseMetadata(unittest.TestCase):
    def test_version_is_single_source_for_module_and_cli(self):
        result = subprocess.run(
            [sys.executable, "-m", "vaultx", "--version"],
            check=True,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.stdout.strip(), vaultx.__version__)


if __name__ == "__main__":
    unittest.main()
