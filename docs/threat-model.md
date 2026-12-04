# Threat Model (final submission, v1.0.0)

Scope: a single-user, offline, local CLI password manager. Out of scope
for this version: multi-device sync, network attacks, and malicious
insiders with root/kernel-level access (a fully compromised OS can always
defeat a userspace application — this is documented as an accepted
limitation, not mitigated).

Method: assets and trust boundaries first, then threats grouped by the
four areas requested (master password, vault at rest, vault in memory,
interface), each with an intended mitigation and residual risk.

## Assets

- The **master password** (never stored).
- The **derived encryption key** (exists only in memory during a session).
- The **vault file** (`vault.json`) containing all secrets, encrypted.
- The **plaintext entries** while displayed or copied to clipboard.

## Trust boundaries

- Disk (multi-user machine, backups, other processes) — untrusted.
- RAM (other processes, swap, core dumps) — semi-trusted; assumed the OS
  itself is not compromised, but other unprivileged processes might be.
- Terminal / clipboard — semi-trusted; shoulder-surfing, screen recording,
  and other clipboard-reading apps are realistic threats for a password
  manager specifically.

## 1. Master password threats

| # | Threat | Mitigation |
|---|--------|------------|
| M1 | Offline brute-force / dictionary attack against a stolen vault file | Argon2id KDF with high memory/time cost (tunable, see design-decisions.md) makes each guess expensive; salted per-vault so no rainbow tables |
| M2 | Weak master password chosen by user | At `init` and `change-master`: ≥ 12 characters, not repetitive, and a zxcvbn score ≥ 3 (of 4); weak passwords are rejected with zxcvbn's generic warning, never echoing the password |
| M3 | Shoulder-surfing / terminal echo while typing | Input via `getpass.getpass()` — never echoed to terminal, never logged |
| M4 | Master password ends up in shell history, environment variables, or CLI args | CLI never accepts the password as an argument or flag; interactive prompt only |
| M5 | Online guessing (repeated unlock attempts) | Not applicable in v1 (no network service), but noted as future work if a daemon/API is ever added: attempt throttling / exponential backoff |

## 2. Vault-at-rest threats

| # | Threat | Mitigation |
|---|--------|------------|
| S1 | Attacker reads `vault.json` from disk or a backup | Content is AES-256-GCM encrypted; ciphertext is useless without the master password |
| S2 | Attacker tampers with the vault file (bit-flip, truncation, swapping ciphertext) | GCM provides authenticated encryption — decryption fails closed on any modification (auth tag check), including tampering with associated header data (version/KDF params bound as AAD) |
| S3 | Nonce reuse under the same key, which breaks AES-GCM confidentiality | Fresh random 96-bit nonce generated per encryption operation via CSPRNG (`os.urandom`); the whole vault is re-encrypted as one blob per save so a nonce is only ever used once per key |
| S4 | Other local users / processes reading the file | File created with `0600` permissions (owner read/write only) at rest |
| S5 | Crash or power loss during save corrupts the vault | Atomic write: write to temp file, `fsync`, then `os.replace()` over the original |
| S6 | Salt or KDF parameters tampered with to weaken future key derivation | KDF parameters and salt are covered by the GCM authentication tag (AAD), so tampering is detected on next unlock |
| S7 | Attacker edits KDF parameters to absurd values (e.g. 100 GB memory) so the unlock exhausts RAM/CPU *before* the AAD check can run | KDF parameters are range-checked before derivation (19 MiB–4 GiB, t 1–20, p 1–16, 16-byte salt); malformed envelopes rejected before any crypto |
| S8 | Another local user plants a symlink or their own file at the vault path (e.g. in a shared directory) so the victim unlocks / overwrites a file the attacker controls | POSIX: the vault is refused (generic error, `access_denied` logged, before any password prompt) if `lstat` shows a symlink or `st_uid` ≠ the current user; opened with `O_NOFOLLOW` to close the check-to-open race. Skipped on Windows |
| S9 | A planted `vault.log` symlink redirects audit-log appends into another file the user can write | Log opened with `O_NOFOLLOW` (where available) on the checked file descriptor; on failure a generic warning is printed and the command continues without logging |

## 3. Vault-in-memory threats

| # | Threat | Mitigation | Residual risk |
|---|--------|------------|----------------|
| V1 | Decrypted secrets lingering in memory and swapped to disk | Sensitive buffers held as mutable `bytearray`s and explicitly zeroed after use; session key is dropped and overwritten on lock | Python's garbage collector and immutable `str`/`bytes` objects can leave copies in memory that cannot be reliably zeroed — this is a documented limitation of pure-Python, not a solved problem |
| V2 | Process memory dump / debugger attached to a running session exposes the key or plaintext | Minimize the time secrets are held decrypted (process per command, key dropped before the clipboard wait); core dumps disabled at start-up (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0` on Linux); session key `mlock`ed (best effort) | Implemented. A root-level debugger or a compromised kernel is out of scope |
| V3 | Secrets left decrypted after the CLI command finishes | Vault auto-locks (key discarded) at the end of every CLI invocation, since each command is a fresh process; no long-running unlocked daemon in v1 | N/A for v1's process-per-command model |

## 4. Interface threats

| # | Threat | Mitigation |
|---|--------|------------|
| I1 | Password printed to stdout and captured by terminal scrollback/logging/screen-recorders | No command prints a stored password. `get` copies to the clipboard only (the Checkpoint 1 `--show` flag was removed in Checkpoint 2); `show` masks the password; if no clipboard exists, `get` fails rather than printing |
| I2 | Password left on the clipboard indefinitely, readable by other apps | Clipboard is always cleared automatically after a `get` (default 20 s, `--clear-after` 5–600 s; cannot be disabled) |
| I3 | Sensitive data written to application logs or error/debug output | No plaintext secret is ever passed to a logging call; exceptions are caught and re-raised with generic messages before any logging layer |
| I4 | Command-line arguments containing secrets visible via `ps`/process list | No command accepts a password or secret value as a CLI argument; all secret input goes through interactive prompts |
| I5 | Malicious/careless entry data (e.g. a "note" containing shell metacharacters) causing injection if ever templated into a shell command | Entries are only ever passed to `subprocess` clipboard calls as argument lists (no `shell=True`), never interpolated into a shell string |
| I6 | Terminal escape sequences stored in a title/note (e.g. `\x1b[2J`) manipulate the terminal when displayed | Control characters are rejected on input (validation.py) and any vault-sourced text is additionally sanitised before printing |
| I7 | Malformed or oversized input (huge notes, `javascript:` URLs, NUL bytes, path-like user names) | Allow-list validation of every field on input and on load from disk; argparse range checks for numeric options |

## 5. Access-control threats (added in Checkpoint 3)

| # | Threat | Mitigation |
|---|--------|------------|
| A1 | A user opens or modifies another user's vault (e.g. via `--vault ../bob/vault.json`) | Vault owner is stored in the header and bound into the GCM AAD; `unlock` refuses a non-owner before prompting, and editing the owner field breaks decryption |
| A2 | A record operation bypasses the ownership check | All record operations live in `Vault` and take the acting user; the CLI only uses `Session` methods. Every operation is covered by a test that a non-owner is denied and nothing changes |
| A3 | Repudiation / undetected misuse | Structured audit log of unlocks (success/failure), record operations, access denials and errors, without secrets; a random per-invocation `session_id` groups the events of one run |

## Implementation status (final submission)

| Threat | Status |
|---|---|
| M1, M3, M4, S1–S9, I1, I3–I7, A1–A3 | Implemented and covered by tests (S8/S9 on POSIX) |
| M2 | Implemented: ≥ 12 chars, not repetitive, zxcvbn score ≥ 3 (first 72 characters scored, zxcvbn's input limit) |
| I2 | Implemented (default 20 s, 5–600 s, cannot be disabled; Ctrl+C clears immediately) |
| V1 | Implemented as far as Python allows: master password and key held in `bytearray`, zeroed on every path (tested), key `mlock`ed best effort; `str` copies of entries remain (accepted limitation) |
| V2 | Implemented: core dumps disabled; non-dumpable on Linux. A root-level debugger is out of scope |
| V3 | Implemented (process-per-command; key wiped in `finally`) |
| M5 | N/A (no network service) |

## Explicitly out of scope / accepted risk
