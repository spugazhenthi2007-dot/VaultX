import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from vaultx.storage import database


class TestDatabasePath(unittest.TestCase):
    def test_windows_uses_local_appdata(self):
        with patch("vaultx.storage.database.sys.platform", "win32"), patch.dict(
            os.environ, {"LOCALAPPDATA": r"C:\Users\Example\AppData\Local"}, clear=False
        ):
            path = database._default_database_path()
        self.assertEqual(
            path,
            Path(r"C:\Users\Example\AppData\Local") / "VaultX" / "vaultx.db",
        )

    def test_xdg_path_is_used_when_set(self):
        with patch("vaultx.storage.database.sys.platform", "linux"), patch.dict(
            os.environ, {"XDG_DATA_HOME": "/tmp/xdg-data"}, clear=False
        ):
            path = database._default_database_path()
        self.assertEqual(path, Path("/tmp/xdg-data/vaultx/vaultx.db"))

    def test_database_connection_creates_parent_directory(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "nested" / "vaultx.db"
            with patch.object(database, "DATABASE_PATH", target):
                database.initialize_database()
            self.assertTrue(target.is_file())

    def test_previous_project_database_is_copied_to_new_location(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            legacy = base / "old" / "vaultx.db"
            current = base / "new" / "VaultX" / "vaultx.db"
            legacy.parent.mkdir(parents=True)
            legacy.write_bytes(b"sqlite database backup marker")
            with patch.object(database, "_DEFAULT_DATABASE_PATH", current), patch.object(
                database, "_LEGACY_PROJECT_DATABASE_PATH", legacy
            ):
                database._migrate_database_location_if_needed(current)
            self.assertEqual(current.read_bytes(), legacy.read_bytes())
            self.assertTrue(legacy.exists())


if __name__ == "__main__":
    unittest.main()
