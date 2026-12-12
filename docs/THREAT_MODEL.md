# VaultX threat model

## Scope and assumptions

VaultX protects a local vault against a lost powered-off device and a copied
database when the master passphrase is strong. The operating system, Python
runtime, and user account are trusted while the vault is locked. The user
stores the recovery key offline and treats CSV exports and backups as
sensitive. See [SECURITY_EVALUATION.md](SECURITY_EVALUATION.md) for test
evidence.

## Attacker profiles

1. A thief with a powered-off laptop.
2. An attacker with a copy of the database or a backup.
3. Local malware running as the current user.
4. Someone at the unlocked keyboard.
5. A supply-chain attacker compromising a dependency or build.

## STRIDE by asset

| Asset | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
|---|---|---|---|---|---|---|
| Master password | Keylogger risk | N/A | Audit event only | Memory/UI risk | Throttle at keyboard | Host compromise |
| Recovery key | Theft or imitation | Checksum detects input errors | No non-repudiation | Offline storage risk | Can be destroyed | Host compromise |
| DEK/sub-keys in memory | Session authentication | GCM/HMAC detect corruption | No forensic guarantee | Python copies may remain | Lock clears best-effort | Same-user malware |
| DB file | Password slot gates unlock | GCM, row AAD, whole-vault HMAC | Audit does not prove authorship | Encrypted at rest | Deletion/corruption | Filesystem/OS risk |
| Backups | Password/recovery verification | Verified before restore | Backup timestamps only | Encrypted but highly sensitive | Loss or deletion | Filesystem/OS risk |
| Clipboard | Other process can replace it | Conditional clearing only | No clipboard provenance | History/screen readers | Clipboard provider failure | Same-user malware |
| UI windows | Re-authentication | Screen capture blocking best effort | Structured audit events | Shoulder surfing/screenshots | Tk/desktop failure | Host compromise |
| CSV files | User-controlled input | Validation and warnings | Export is user action | Plaintext by design | Huge/malformed input | Import parser boundary |
| Logs | Process identity is local | Rotating file can be altered | Events are not proof | API accepts no free text | Disk exhaustion | Filesystem/OS risk |
| Breach-check network | TLS/provider trust | HTTPS response not vault data | No remote audit claim | Only password hash prefix is sent | Network failure | Dependency/provider risk |
| Dependencies | Package provenance | Hash-pinned lock and audits | Build records | Malicious package can read all | Vulnerable package | Supply-chain code execution |

## Attack tree: obtain a stored password

```mermaid
flowchart TD
    ROOT[Obtain stored password]
    ROOT --> DB[Copy database]
    ROOT --> MEM[Read unlocked process memory]
    ROOT --> UI[Observe reveal or clipboard]
    ROOT --> REC[Steal recovery key]
    DB --> GUESS[Offline guessing]
    DB --> TAMPER[Tamper to bypass checks]
    MEM --> MAL[Same-user malware]
```

| Branch | Mitigation or accepted risk |
|---|---|
| Database copy / guessing | Argon2id bounds, strong passphrase guidance, separate wrapped DEK |
| Database tampering | AES-GCM, row-bound AAD, whole-vault integrity tag |
| Memory | Mutable session buffer and lock are best effort; immutable Python copies remain a limitation |
| UI/clipboard | Masked lists, re-authentication, timed conditional clearing, optional capture blocking |
| Recovery key | Human-friendly checksum; user must store it offline |
| Malware/keylogger | Explicit non-goal while host/account is compromised |

## Throttle and memory limitations

Failed interactive authentication is throttled as a speed bump for someone at
the keyboard. It does not make a copied database resistant to offline guesses;
Argon2id cost and passphrase entropy do that. Python cannot guarantee complete
zeroization of immutable strings or every temporary cryptographic copy.

## Explicit non-goals

Cloud synchronization, a fully compromised operating system, keyloggers,
malware running as the user, unlocked-workstation protection, guaranteed
clipboard erasure, guaranteed screen-capture prevention, independent audit,
and browser/native-messaging integration are out of scope.
