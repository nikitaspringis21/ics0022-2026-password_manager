# Secure Password Manager — Report (Draft, Checkpoint 3)

*ICS0022 Secure Programming, 2026. Author: Nikita Springis.*

## 1. Introduction

### 1.1 Problem

Password reuse is one of the most common causes of account compromise.
A password manager lets a user keep a different, strong password for
every service while remembering only one master password. That makes
the manager itself a high-value target: whoever gets the vault *and* the
master password gets everything. The goal of this project was to build a
small password manager in which the security properties are deliberate,
explained and tested, rather than assumed.

### 1.2 Scope and goals

`pwmanager` is a local, offline command-line tool written in Python.

In scope:

- Encrypting the vault at rest with a key derived from the master
  password.
- Authenticating the user by the master password; authorising every
  record operation by owner.
- Never displaying stored passwords in the terminal.
- Validating all input, logging security events without leaking secrets,
  and handling secrets in memory as carefully as Python allows.

Out of scope (see `threat-model.md`): network sync, browser
integration, and an attacker who already has root/kernel access to the
running machine.

### 1.3 Security objectives

1. **Confidentiality** of stored credentials on disk and in backups.
2. **Integrity**: any modification of the vault file is detected.
3. **Authentication/authorisation**: only the owner, with the correct
   master password, can read or change records.
4. **Minimal exposure**: secrets are never printed, logged, passed as
   arguments, or kept in memory longer than needed.
5. **Fail-safe errors**: failures never reveal secrets or internal
   details.

## 2. Implementation

### 2.1 Architecture

The code is layered with dependencies pointing one way only:

```
cli.py  →  vault/session.py  →  vault/vault.py  →  crypto/*, storage/*
                 ↘ audit.py, validation.py (cross-cutting)
```

| Module | Responsibility |
|---|---|
| `cli.py` | argparse commands: `init`, `add`, `get`, `show`, `list`, `edit`, `delete`, `change-master`; top-level error handling |
| `vault/session.py` | Master-password prompt, unlock by trial decryption, session key, access-controlled + audited record operations, lock |
| `vault/vault.py` | Entry list, ownership checks, seal/unseal to the on-disk envelope |
| `models.py`, `validation.py` | Entry data model and allow-list validation of every field |
| `crypto/kdf.py`, `crypto/cipher.py` | Argon2id key derivation, AES-256-GCM |
| `crypto/memutil.py` | Buffer wiping, `mlock`, disabling core dumps |
| `storage/file_storage.py` | Atomic, `0600` file writes; safe loading |
| `audit.py` | Structured JSON-Lines audit log |

Each CLI invocation is a separate process: unlock → one operation →
save → lock. No decrypted data survives the command.

### 2.2 Cryptography

- **Key derivation:** Argon2id (`argon2-cffi`), 256 MiB memory, 4
  iterations, parallelism 4, 128-bit random salt per vault, 256-bit
  output. On the development machine (Apple Silicon) one derivation
  takes about 0.2 s. The OWASP baseline of 64 MiB/t=3 took only
  0.03 s, so the cost was raised.
- **Encryption:** AES-256-GCM (`cryptography`), a fresh 96-bit random
  nonce on every save. The whole entry list is encrypted as one blob.
- **Associated data:** the header `{version, owner, kdf}` is passed as
  AAD, so changing the KDF parameters, the format version or the owner
  makes decryption fail.
- **Master password:** never stored, not even as a hash. It is checked
  by trial decryption: the GCM tag only verifies with the right key.
- **Parameter bounds:** KDF parameters read from the file are
  range-checked *before* derivation. Without this, an attacker could
  set a huge memory cost and exhaust memory before the tag is checked.

### 2.3 Secure memory handling

Python cannot guarantee that a secret is erased: `str` and `bytes` are
immutable, and the interpreter may copy them. The implementation does
what is realistically possible:

- The master password is converted to a `bytearray` right after the
  prompt; the derived key is a `bytearray`. Both are overwritten with
  zeros (`memutil.zero`) in `finally` blocks, on success, on a wrong
  password and on exceptions.
- The session key is `mlock`ed (best effort) so it is not swapped to
  disk, and is wiped and unlocked in `Session.lock()`, which every
  command calls in a `finally` block. `lock()` also clears the
  decrypted entry list.
- `change-master` wipes the old key after the vault is re-encrypted.
- Core dumps are disabled at start-up (`RLIMIT_CORE = 0`; on Linux the
  process is also marked non-dumpable), so a crash cannot write the key
  to disk.
- In `get`, the key is wiped *before* the 20-second clipboard wait.

### 2.4 Input validation and sanitisation

All validation is allow-list based (`validation.py`) and reports the
field name but never the value:

| Field | Rule |
|---|---|
| title | required, 1–100 chars, trimmed, no control characters |
| username | ≤ 256 chars, no control characters |
| password | 1–1024 chars, no NUL; whitespace kept |
| url | empty or `http://` / `https://` with a host, ≤ 2048, no whitespace |
| notes | ≤ 4096 chars; newline and tab allowed, other control chars rejected |
| owner (`--user`) | `[A-Za-z0-9._-]{1,32}` (full match) |
| master password | 12–1024 chars, not repetitive, no NUL |
| `--length`, `--clear-after` | integer, in range (12–128, 0–600) |

All text is normalised to Unicode NFC, so visually identical titles
compare equal. Validation runs in three places: on CLI input before any
password is requested, inside `Vault.add_entry`/`update_entry`, and on
every entry decoded from a vault file. The vault file is treated as
untrusted input too. Output sanitisation (`cli.safe`, which replaces
non-printable characters) remains as a second layer against
terminal-escape injection.

### 2.5 Per-user access control

Each vault has an owner, stored in the authenticated header, and each
entry records its owner. Every record operation in `Vault` (`add`,
`get`, `update`, `delete`, `list`) takes the acting user and raises
`AccessDeniedError` unless that user owns both the vault and the entry.
The CLI never touches `Vault` directly. It goes through `Session`
methods, which pass the authenticated session's user, so there is no
path to a record without a check. `unlock()` refuses a non-owner before
asking for a password, and because the owner is part of the AAD, editing
it in the file makes decryption fail. File permissions (`0600`) add
OS-level separation between local accounts.

### 2.6 Structured logging and error handling

`audit.py` writes one JSON object per line to `vault.log` (created
`0600`):

```json
{"ts": "2026-11-27T12:48:54+00:00", "level": "WARNING", "event": "unlock_failed", "user": "alice", "attempt": 1, "outcome": "failure"}
```

Logged events: vault creation, unlock success/failure (with attempt
number), access denied, entry added/viewed/copied/updated/deleted
(by UUID), list, master-password change, command failures and internal
errors. The formatter writes only allow-listed fields, so even a mistaken
`audit.event(..., password=...)` call cannot reach the file. Titles,
usernames, URLs and notes are never logged.

Errors fall into three groups:

- Expected errors (`VaultError`, `ValidationError`, `StorageError`,
  `DecryptionError`, `ClipboardError`) are shown as a short, generic
  message with exit code 1. Wrong password and tampered file give the
  same message.
- `Ctrl+C`/EOF prints "Aborted." and exits with code 130.
- Any other exception prints a generic "internal error" message, with no
  traceback because tracebacks can contain local variables such as
  secrets. Only the exception type is logged, and the exit code is 2.

### 2.7 Interface

Secrets are only entered through non-echoing `getpass` prompts, never as
arguments or environment variables. `get` copies to the clipboard and
clears it after 20 s, or immediately on Ctrl+C, but only if the
clipboard still holds our password. `show` masks the password. There is
no option to print a password. `add/edit --generate` uses `secrets`
(CSPRNG). `delete` asks for confirmation.

## 3. Security Analysis

### 3.1 Threats and mitigations

The full STRIDE-style table is in `docs/threat-model.md`. In summary:

| Threat | Mitigation | Verified by |
|---|---|---|
| Stolen vault file, offline brute force | Argon2id 256 MiB/t=4, per-vault salt | `test_kdf.py` |
| Tampering (ciphertext, header, owner) | AES-GCM tag + AAD over `{version, owner, kdf}` | `test_vault_roundtrip.py`, `test_access_control.py` |
| Memory-exhaustion via edited KDF params | Range checks before derivation | `test_kdf.py` |
| Password shown on screen / in scrollback | No print path; clipboard with auto-clear | `test_cli.py::test_no_command_prints_the_password` |
| Secrets in shell history / `ps` | Prompts only, never argv | design + CLI tests |
| Secrets in logs or error output | Allow-listed log fields; generic errors; no tracebacks | `test_audit.py`, `test_cli.py::test_unexpected_error_has_no_traceback` |
| Terminal escape / control-char injection | Rejected on input, sanitised on output | `test_validation.py`, `test_cli.py` |
| Malformed or oversized input | Length/type/charset limits, URL scheme allow-list | `test_validation.py` (41 cases) |
| Another user reading/modifying records | Owner checks on every operation, owner in AAD, `0600` | `test_access_control.py` |
| Key/password left in memory, swap, core dump | `bytearray` + zeroing, `mlock`, no core dumps | `test_memory.py` |
| Corrupted vault after crash | Atomic write (temp + fsync + rename) | `test_storage.py` |

### 3.2 Testing and tools

- **Unit/integration tests:** 131 `pytest` tests, all passing. They
  include input-validation edge cases (empty, boundary lengths, control
  characters, ANSI escapes, RTL override, NUL bytes, `javascript:`/
  `file:` URLs, path-like user names, non-string types from a forged
  vault) and memory checks (a spy on `zero()` confirms the password and
  key buffers are wiped after init, after each failed attempt, after a
  successful unlock and on lock; core-dump limit is 0; `mlock` never
  raises).
- **Static analysis:** `bandit -r src`: 0 high, 0 medium, 2 low. Both
  low findings are "possible hardcoded password" false positives (a
  dummy `"x"` used to validate the other fields before unlocking, and a
  length constant).
- **Dependency audit:** `pip-audit -r requirements.txt`: no known
  vulnerabilities (cryptography 50.0.2, argon2-cffi 25.1.0,
  pyperclip 1.11.0).
- **Bugs found by tests in this checkpoint:** the owner-name regex
  accepted a trailing newline (`re.match` with `$`), fixed with
  `fullmatch`; and a keyword clash in `update_entry(title=…)` broke
  renaming, fixed with positional-only parameters.

### 3.3 Residual risks and limitations

- **Python memory model.** Decrypted entries are `str` objects, and the
  password copied for `get` is a `str`. These cannot be wiped and may
  remain in memory until garbage-collected. `mlock` and disabled core
  dumps reduce, but do not remove, this exposure. A C/Rust core would
  be needed for strong guarantees.
- **Compromised host.** Malware running as the same user can read the
  clipboard, log keystrokes or read process memory on systems without
  `PR_SET_DUMPABLE`, such as macOS. This is out of scope by design.
- **Clipboard.** Other applications and clipboard history managers can
  read the password during the 20-second window.
- **Access control is local.** Users are separated by owner checks and
  OS file permissions, not by a separate server. A user with root can
  copy any file. However, they would still need the master password to
  decrypt it.
- **Master-password strength** is checked by length and repetition only;
  a proper estimator such as zxcvbn is not yet integrated.
- **Metadata.** The audit log shows when a vault was used and by which
  owner name, though not which entries by name. Non-secret fields
  (`--username`, `--url`, `--notes`) given as arguments are visible in
  shell history.

## 4. Conclusion

The project delivers a working, offline password manager whose main
security properties are explicit and tested. Its key features are
authenticated encryption with a tuned memory-hard KDF, no path that
prints a stored password, validation of every field at every trust
boundary, owner checks on every record operation, a structured audit log
that cannot carry secrets, and careful, tested wiping of key material.

The most important lessons were:

1. **Authenticate everything you read, and bound what you can't
   authenticate yet.** The KDF-parameter memory-exhaustion issue showed
   that the gap between parsing and verification matters.
2. **Secure defaults beat options.** Removing `--show` was safer than
   documenting it.
3. **Tests find real bugs in security code.** Writing edge-case tests
   uncovered a regex that accepted a newline and a broken rename path.
4. **Language choice limits memory safety.** In Python, secure memory
   handling is best effort, and the report says so honestly instead of
   overstating it.

Future work: a zxcvbn strength estimator, an optional strength check for
stored entries, encrypted export/backup, and moving key handling into a
small native extension so key material can be reliably wiped.

---
*Draft. To finalise: add figures (architecture diagram, sample audit
log), a benchmark table across machines, and references (OWASP Password
Storage Cheat Sheet, RFC 9106 Argon2, NIST SP 800-38D GCM).*
