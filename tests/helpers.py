"""Shared test helpers for VaultX."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.storage import database


class VaultTestCase(unittest.TestCase):
    """Base case that isolates each test in a temporary vault database."""

    MASTER = "Correct-Horse-Battery-Staple-42!"

    def setUp(self) -> None:
        """Create a temporary directory and patch the database path."""
        super().setUp()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test.db"
        self._path_patcher = patch.object(database, "DATABASE_PATH", self.db_path)
        self._path_patcher.start()

    def tearDown(self) -> None:
        """Stop the database-path patch and remove the temporary directory."""
        self._path_patcher.stop()
        self.temp_dir.cleanup()
        super().tearDown()
