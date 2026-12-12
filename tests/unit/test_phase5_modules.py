import logging
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tests.helpers import VaultTestCase
from vaultx.core.audit import Event, configure_logging, log_event
from vaultx.core.autolock import (
    seconds_until_lock,
    should_autolock,
    workstation_is_locked,
)
from vaultx.core.backup import create_backup, prune_backups, restore_backup
from vaultx.core.breach_check import parse_range_response
from vaultx.core.health import analyze_vault
from vaultx.core.importer import export_csv
from vaultx.core.instance_lock import acquire, release
from vaultx.core.manager import initialize_vault, save_credential, unlock_vault
from vaultx.core.rollback_anchor import check_anchor, record_anchor
from vaultx.core.window_protect import set_capture_excluded


class TestPhase5PureModules(unittest.TestCase):
    def test_autolock_helpers_and_platform_guard(self):
        self.assertTrue(should_autolock(10, 10))
        self.assertFalse(should_autolock(1, 0))
        self.assertEqual(seconds_until_lock(2, 10), 8)
        self.assertFalse(workstation_is_locked())
        self.assertFalse(set_capture_excluded(1, True))

    def test_breach_parser_ignores_padding(self):
        self.assertEqual(parse_range_response("ABC:0\nDEF:4\n", "ABC"), 0)
        self.assertEqual(parse_range_response("ABC:0\nDEF:4\n", "DEF"), 4)

    def test_instance_lock_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vaultx.lock"
            self.assertTrue(acquire(path))
            self.assertFalse(acquire(path))
            release()
            self.assertTrue(acquire(path))
            release()

    def test_audit_event_only(self):
        with tempfile.TemporaryDirectory() as directory:
            configure_logging(Path(directory))
            log_event(Event.COPY, credential_id=7)
            handlers = logging.getLogger("vaultx.audit").handlers
            for handler in list(handlers):
                handler.flush()
            text = (Path(directory) / "vaultx.log").read_text(encoding="utf-8")
            self.assertIn("COPY", text)
            self.assertIn("id=7", text)
            self.assertNotIn("secret", text.casefold())
            for handler in list(handlers):
                logging.getLogger("vaultx.audit").removeHandler(handler)
                handler.close()

    @patch("vaultx.core.rollback_anchor._backend")
    def test_anchor_never_decreases(self, backend):
        class FakeKeyring:
            value = None

            @classmethod
            def get_password(cls, *_args):
                return cls.value

            @classmethod
            def set_password(cls, _service, _key, value):
                cls.value = value

        backend.return_value = FakeKeyring
        vault_id = b"abcdefghijklmnop"
        record_anchor(vault_id, 10)
        record_anchor(vault_id, 5)
        self.assertFalse(check_anchor(vault_id, 10))
        self.assertTrue(check_anchor(vault_id, 9))


class TestPhase5VaultModules(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.password = "PhaseFive-Canary-Password-2026!"
        initialize_vault(self.password)
        self.session = unlock_vault(self.password)

    def tearDown(self):
        if self.session.is_active:
            self.session.lock()
        super().tearDown()

    def test_backup_restore_prune_and_health(self):
        save_credential(
            "Health",
            "user",
            "weak",
            self.session,
            notes="health note",
        )
        backup = create_backup(self.db_path.with_name("backup.vaultx-backup"))
        self.assertTrue(backup.exists())
        report = analyze_vault(self.session, self.password)
        self.assertTrue(report.weak)
        restore_backup(backup, master_password=self.password)
        self.assertEqual(prune_backups(5), 0)

    def test_export_is_protected_and_file_created(self):
        save_credential("Export", "user", "safe-password", self.session)
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "export.csv"
            export_csv(destination, self.password, self.session)
            self.assertIn("safe-password", destination.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
