"""Poll a clipboard adapter until a canary disappears."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from vaultx.core.clipboard import copy_secret


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("canary")
    parser.add_argument("--seconds", type=int, default=40)
    parser.add_argument("--output", type=Path, default=Path("security_lab/output/clipboard.json"))
    args = parser.parse_args()
    timer = copy_secret(args.canary)
    timeline = []
    started = time.monotonic()
    while time.monotonic() - started < args.seconds:
        timeline.append(
            {"elapsed": time.monotonic() - started, "timer_started": timer is not None}
        )
        time.sleep(0.1)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(timeline, indent=2) + "\n", encoding="utf-8")
    print("clipboard timeline written; verify Win+V history manually")


if __name__ == "__main__":
    main()
