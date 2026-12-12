import sqlite3
import unittest

from tests.helpers import VaultTestCase
from vaultx.crypto.constants import SQLITE_APPLICATION_ID, SQLITE_USER_VERSION
from vaultx.errors import UnsupportedVaultVersionError
from vaultx.storage import database


class TestDatabase(VaultTestCase):

    def setUp(self):
        super().setUp()
        database.initialize_database()

    def test_initialize_creates_file_without_tables(self):
        self.assertTrue(self.db_path.is_file())
        with database.get_connection() as connection:
            tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        self.assertEqual(tables, [])

    def test_detect_empty_database(self):
        with database.get_connection() as connection:
            self.assertEqual(database.detect_format(connection), "empty")

    def test_create_v2_schema_marks_the_database(self):
        with database.transaction() as connection:
            database.create_v2_schema(connection)
        with database.get_connection() as connection:
            self.assertEqual(database.detect_format(connection), "v2")
            app_id = connection.execute("PRAGMA application_id").fetchone()
            user_version = connection.execute("PRAGMA user_version").fetchone()
        self.assertEqual(app_id[0], SQLITE_APPLICATION_ID)
        self.assertEqual(user_version[0], SQLITE_USER_VERSION)

    def test_detect_v1_from_populated_legacy_table(self):
        with database.get_connection() as connection:
            connection.execute(
                "CREATE TABLE credentials (id INTEGER PRIMARY KEY, salt BLOB)"
            )
            connection.execute("INSERT INTO credentials (id) VALUES (1)")
        with database.get_connection() as connection:
            self.assertEqual(database.detect_format(connection), "v1")

    def test_detect_empty_when_legacy_tables_have_no_rows(self):
        with database.get_connection() as connection:
            connection.execute(
                "CREATE TABLE credentials (id INTEGER PRIMARY KEY, salt BLOB)"
            )
        with database.get_connection() as connection:
            self.assertEqual(database.detect_format(connection), "empty")

    def test_create_v2_schema_drops_empty_legacy_tables(self):
        with database.get_connection() as connection:
            connection.execute(
                "CREATE TABLE credentials (id INTEGER PRIMARY KEY, salt BLOB)"
            )
        with database.transaction() as connection:
            database.create_v2_schema(connection)
        with database.get_connection() as connection:
            legacy = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'credentials'"
            ).fetchone()
        self.assertIsNone(legacy)

    def test_check_database_file_accepts_v2(self):
        with database.transaction() as connection:
            database.create_v2_schema(connection)
        database.check_database_file(self.db_path)

    def test_check_database_file_rejects_plain_database(self):
        with self.assertRaises(UnsupportedVaultVersionError):
            database.check_database_file(self.db_path)

    def test_check_database_file_rejects_missing_file(self):
        with self.assertRaises(UnsupportedVaultVersionError):
            database.check_database_file(self.db_path.with_name("missing.db"))

    def test_transaction_rolls_back_on_error(self):
        with self.assertRaises(RuntimeError), database.transaction() as connection:
            connection.execute(
                "CREATE TABLE sample (value TEXT)"
            )
            connection.execute("INSERT INTO sample VALUES ('x')")
            raise RuntimeError("boom")
        with database.get_connection() as connection:
            exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'sample'"
            ).fetchone()
        self.assertIsNone(exists)

    def test_backup_database_copies_contents(self):
        with database.transaction() as connection:
            database.create_v2_schema(connection)
        destination = self.db_path.with_name("backup.db")
        result = database.backup_database(destination)
        self.assertEqual(result, destination)
        self.assertTrue(destination.is_file())
        connection = sqlite3.connect(destination)
        try:
            row = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name = 'records'"
            ).fetchone()
        finally:
            connection.close()
        self.assertIsNotNone(row)


if __name__ == "__main__":
    unittest.main()
