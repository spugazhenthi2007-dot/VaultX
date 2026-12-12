# VaultX release checklist

Release: `0.2.0`  Date: `2026-12-12`

- [ ] CI green on Windows/Linux and Python 3.11/3.12; coverage gate passes.
- [ ] `pip-audit` and `bandit` clean.
- [x] `requirements.lock` regenerated with hashes.
- [ ] Security lab L1-L5 rerun; `SECURITY_EVALUATION.md` updated with evidence.
- [ ] Previous-release migration tested on a copy; backup and data equality verified.
- [ ] Manual Windows 10/11 checklist executed.
- [x] Version matches in `vaultx/__init__.py`, `pyproject.toml`, and `CHANGELOG.md`.
- [ ] Signed git tag created where possible.
- [ ] Build output files hashed and hashes published in release notes.
- [x] README and `SECURITY.md` reviewed.

The unchecked items require a release operator or clean Windows build
environment; this repository does not claim those manual results have already
been performed.
