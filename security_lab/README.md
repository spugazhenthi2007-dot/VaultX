# VaultX self-attack security lab

These tools are for **your own throw-away test vault only, with canary data
only. Never run them against anything you do not own.**

All output belongs in `security_lab/output/`, which is git-ignored. The lab
does not create production vaults and must not be pointed at a user's real
data directory.

The memory-forensics procedures are intentionally manual: process dumps can
contain passwords and key material and must be deleted securely after review.
