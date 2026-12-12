"""Run bounded whole-file tamper probes against a disposable vault copy."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from vaultx.storage import database


def run_suite(source: Path, output: Path) -> list[dict[str, object]]:
    output.mkdir(parents=True, exist_ok=True)
    results = []
    original = source.read_bytes()
    mutations = {
        "flip_first_byte": bytes([original[0] ^ 1]) + original[1:],
        "truncate_tail": original[:-32],
    }
    for name, data in mutations.items():
        target = output / f"{name}.db"
        target.write_bytes(data)
        started = time.perf_counter()
        observed = "unexpected"
        try:
            database.check_database_file(target)
        except Exception as exc:
            observed = type(exc).__name__
        results.append(
            {
                "mutation": name,
                "exception": observed,
                "elapsed_seconds": time.perf_counter() - started,
                "verdict": observed in {"VaultIntegrityError", "UnsupportedVaultVersionError"},
            }
        )
    return results


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("vault_copy", type=Path)
    parser.add_argument("--output", type=Path, default=Path("security_lab/output/tamper"))
    args = parser.parse_args()
    report = run_suite(args.vault_copy, args.output)
    report_path = args.output.parent / "tamper_suite.json"
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for row in report:
        print(row["mutation"], row["exception"], row["verdict"])


if __name__ == "__main__":
    main()
