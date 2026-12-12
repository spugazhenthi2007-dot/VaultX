# Memory forensics procedure

Use only a disposable canary vault. Capture process dumps in these states:
locked, just unlocked, after list, after reveal, after copy, after lock, and
after auto-lock. On Windows use Task Manager **Create dump file** or ProcDump;
on Linux use `gcore` or `py-spy dump`. Store dumps outside the repository and
delete them securely after analysis.

Run `scan_dump_for_canary.py` for UTF-8 and UTF-16LE canaries, then
`find_key_in_dump.py` against a known record blob. Record only counts and
locations in `docs/SECURITY_EVALUATION.md`, never commit dumps.
