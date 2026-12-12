"""Measure the cost of guesses against a copied VaultX database."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from vaultx.crypto.key_slots import SLOT_PASSWORD, unwrap_password_slot
from vaultx.storage import database, vault_store


def _guess(path: Path, candidate: str) -> bool:
    connection = database.open_connection(path)
    try:
        header = vault_store.read_header(connection)
        slots = vault_store.read_slots(connection)
        slot = next(item for item in slots if item.slot_type == SLOT_PASSWORD)
        unwrap_password_slot(slot, header["vault_id"], candidate)
        return True
    except Exception:
        return False
    finally:
        connection.close()


def benchmark(path: Path, wordlist: Path) -> dict:
    guesses = [
        line.strip()
        for line in wordlist.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    sample = guesses[:1] or ["benchmark-only"]
    started = time.perf_counter()
    for _ in range(20):
        _guess(path, sample[0])
    elapsed = time.perf_counter() - started
    guesses_per_second = 20 / max(elapsed, 1e-9)
    found_at = None
    for index, candidate in enumerate(guesses):
        if _guess(path, candidate):
            found_at = index
            break
    projections = {}
    for bits in (30, 40, 50, 60, 70, 80):
        projections[str(bits)] = {
            "machine_years": (2 ** (bits - 1) / guesses_per_second)
            / (365.25 * 24 * 3600),
            "assumption_100x_years": (2 ** (bits - 1) / (guesses_per_second * 100))
            / (365.25 * 24 * 3600),
            "assumption_10000x_years": (2 ** (bits - 1) / (guesses_per_second * 10000))
            / (365.25 * 24 * 3600),
        }
    return {
        "sample_count": 20,
        "seconds_per_guess": elapsed / 20,
        "guesses_per_second": guesses_per_second,
        "found_candidate_index": found_at,
        "projections": projections,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("vault_copy", type=Path)
    parser.add_argument("wordlist", type=Path)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("security_lab/output/offline_guess.json"),
    )
    args = parser.parse_args()
    result = benchmark(args.vault_copy, args.wordlist)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print("metric                       value")
    for key in ("seconds_per_guess", "guesses_per_second", "found_candidate_index"):
        print(f"{key:28} {result[key]}")


if __name__ == "__main__":
    main()
