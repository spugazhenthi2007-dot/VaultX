"""Standalone bounded parser fuzz loop."""

from __future__ import annotations

import argparse
import contextlib
import os
import tempfile
import time
from pathlib import Path

from vaultx.core.generator import load_wordlist
from vaultx.core.importer import parse_csv
from vaultx.crypto.recovery_key import parse_recovery_key
from vaultx.errors import ImportFormatError, RecoveryKeyFormatError


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--minutes", type=float, default=1)
    args = parser.parse_args()
    end = time.monotonic() + max(0, args.minutes) * 60
    executions = crashes = 0
    while time.monotonic() < end:
        executions += 1
        with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as handle:
            handle.write(os.urandom(64))
            path = Path(handle.name)
        try:
            with contextlib.suppress(ImportFormatError):
                parse_csv(path)
            with contextlib.suppress(RecoveryKeyFormatError):
                parse_recovery_key(os.urandom(32).hex())
            with contextlib.suppress(OSError, ValueError):
                load_wordlist(path, min_words=1)
        except Exception as exc:
            crashes += 1
            print("unexpected", type(exc).__name__)
        finally:
            path.unlink(missing_ok=True)
    print(f"executions={executions} crashes={crashes}")


if __name__ == "__main__":
    main()
