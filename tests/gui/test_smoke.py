import logging
import tkinter as tk
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from vaultx.crypto import kdf
from vaultx.crypto.kdf import KdfParams
from vaultx.interfaces.app import VaultXApp
from vaultx.storage import database


class TestGuiSmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            cls.root = tk.Tk()
            cls.root.withdraw()
        except tk.TclError as exc:
            raise unittest.SkipTest("Tk display is unavailable") from exc

    @classmethod
    def tearDownClass(cls):
        cls.root.destroy()

    def test_regression_app_starts_and_switches_screen(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "gui.db"
            with patch.object(database, "DATABASE_PATH", path), patch.object(
                kdf, "DEFAULT_PARAMS", KdfParams(1, 64, 1)
            ):
                app = VaultXApp(self.root)
                self.assertTrue(self.root.winfo_exists())
                app._show_start_screen()
                app._lock()
                audit_logger = logging.getLogger("vaultx.audit")
                for handler in list(audit_logger.handlers):
                    audit_logger.removeHandler(handler)
                    handler.close()
