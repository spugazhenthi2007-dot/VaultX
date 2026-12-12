# VaultX security evaluation

## Scope and method

This evaluation covers the local VaultX Phase 5 test and self-attack lab.
Fixtures are temporary databases with canary values only. No production vault
or real user data is used. Automated results are produced by the test suite;
manual and memory-forensics claims require human review.

## Attack matrix

| Attack | Goal | Procedure | Result | Evidence |
|---|---|---|---|---|
| Metadata-only listing | Prevent secret-tier decryption during list/search | Security regression test patches secret `open_sealed` | Pass | `tests/security/test_credential_security.py` |
| Plaintext at rest | Prevent canaries in SQLite | Full database byte scan | Pass | security tests |
| Ciphertext tamper | Detect modified records | Integrity and tamper tests/lab | Pass | `tests/unit/test_integrity.py`, `security_lab/tamper_suite.py` |
| Offline guessing | Measure one KDF guess | Run L1 against a copied fixture | Pending human run | `security_lab/offline_guess_benchmark.py` |
| Memory exposure | Measure Python process residue | State-by-state dump procedure | Pending human run | `security_lab/memory_forensics/` |
| Clipboard exposure | Verify timed clearing and Windows history exclusion | Automated fake test plus manual Win+V check | Partial pending Windows review | `tests/unit/test_clipboard.py`, checklist |

## Offline guessing

Run the benchmark only against a copied test vault. The report records timing
and assumptions for 100x and 10,000x throughput; those are assumptions, not
claims about GPU performance. Use a four- or six-word EFF passphrase and record
the measured estimates here after review.

## Memory exposure

No claim is made that Python erases immutable strings. Complete the dump
procedure and record the actual canary/key matrix before publishing results.

## Residual risks and non-goals

Malware running as the user, keyloggers, memory scraping while unlocked, a
physical attacker with an unlocked session, and operating-system compromise
remain out of scope. Rollback anchoring is optional and depends on the
platform keyring. Clipboard clearing and screen-capture exclusion are
best-effort operating-system features.

## Recommendations

Use a strong master password or long passphrase, store the recovery key
offline, keep encrypted backups on another device, and lock the vault whenever
you leave the workstation.
