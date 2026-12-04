# Design Decisions (final submission, v1.0.0)

These are the final design decisions of the submitted version (1.0.0).
The cryptographic choices were made in Checkpoint 1 for being
well-vetted, boring and easy to justify — not novel — and have been
kept unchanged since; later sections record what each checkpoint added.

## 1. Cryptographic scheme

| Choice | Value | Why |
|--------|-------|-----|
| Key derivation function | **Argon2id** (`argon2-cffi`) | Winner of the Password Hashing Competition; the `id` variant resists both GPU/ASIC cracking and side-channel attacks; recommended by OWASP over PBKDF2/bcrypt/scrypt for new designs |
| KDF parameters | time_cost=4, memory_cost=262144 KiB (256 MiB), parallelism=4 | Checkpoint 3 benchmark: the OWASP baseline (64 MiB, t=3) took only ~0.03 s per derivation on the development Mac; 256 MiB/t=4 takes ~0.2 s there and ~0.5–1 s on older laptops, while staying far below the 4 GiB loader bound |
| Symmetric cipher | **AES-256-GCM** (`cryptography` library, `AESGCM`) | Authenticated encryption (confidentiality + integrity) in one primitive; hardware-accelerated (AES-NI) so it's fast even with large vaults; avoids the classic "encrypt-then-forget-to-MAC" mistake |
| Nonce | 96-bit, `os.urandom(12)`, generated fresh every encryption | Standard GCM nonce size; the whole vault is encrypted as a single blob per save, so a (key, nonce) pair is used exactly once |
| Salt | 128-bit, `os.urandom(16)`, generated once at vault creation, stored alongside the vault | Per-vault salt defeats precomputed/rainbow-table attacks; does not need to be secret |
| Associated data (AAD) | Serialized `{version, owner, kdf params}` header | Binds the header to the ciphertext so an attacker can't swap in weaker KDF parameters or a different version without the tag check failing |
| Master password storage | **Not stored at all**, not even hashed | The correctness of the derived key is implicitly verified by successful GCM decryption (the auth tag check). Storing a separate password hash would be redundant and would add another artifact to protect |

Libraries deliberately avoided: hand-rolled crypto, MD5/SHA1 for
anything security-relevant, ECB mode, and any home-grown "obfuscation".

## 2. Vault file format (v2)

A single JSON file, `vault.json`, containing one opaque envelope. Binary
fields are base64-encoded so the file stays plain JSON:

```json
{
  "version": 2,
  "owner": "alice",
  "kdf": {
    "algorithm": "argon2id",
    "salt": "base64(16 random bytes)",
    "time_cost": 4,
    "memory_cost": 262144,
    "parallelism": 4
  },
  "cipher": {
    "algorithm": "AES-256-GCM",
    "nonce": "base64(12 random bytes)"
  },
  "ciphertext": "base64(AES-GCM output, tag included)"
}
```

The **plaintext** that gets encrypted (never written to disk on its own)
is itself JSON:

```json
{
  "entries": [
    {
      "id": "uuid4",
      "title": "GitHub",
      "username": "alice",
      "password": "correct horse battery staple",
      "url": "https://github.com",
      "notes": "",
      "owner": "alice",
      "created_at": "2026-09-25T12:00:00Z",
      "updated_at": "2026-09-25T12:00:00Z"
    }
  ]
}
```

**Why one encrypted blob for the whole vault, rather than per-entry
encryption:** simpler to reason about for Checkpoint 1 (one nonce per
save, one auth tag to check, atomic write of one file), and vault sizes
for a personal password manager are small enough that decrypting
everything on unlock is not a performance concern. Per-entry encryption
(so a search doesn't require decrypting everything) is listed as a
possible future iteration once the basic scheme is reviewed.

## 3. Decisions made in Checkpoint 2

- **No cleartext display at all.** `get --show` was removed; `get` is
  clipboard-only with a 20 s auto-clear and `show` masks the password.
  Rationale: the assignment requires that the interface never prints
  passwords, and an opt-in flag still ends up in scrollback and screen
  recordings.
- **KDF parameter bounds** (19 MiB–4 GiB memory, t 1–20, p 1–16) are
  enforced when loading a vault, because the header is only
  authenticated after the expensive derivation (threat S7).
- **Unlock retries:** 3 attempts per command. Each attempt already costs a
  full Argon2id derivation, so no extra delay is added.
- **Clipboard clear is synchronous** (the command waits). A detached
  background clearer would need the password passed to a child process;
  doing that without argv/env leakage is deferred.

## 4. Decisions made in Checkpoint 3

- **Vault format v2** adds an `owner` field to the header (bound as AAD)
  and to every entry. v1 vaults from Checkpoint 2 are not read; there were
  no real users, so no migration path was written.
- **Per-user access control** is enforced in the Vault layer: every
  record operation (`add/get/update/delete/list`) takes the acting user
  and raises `AccessDeniedError` unless that user owns the vault *and*
  the entry. The CLI only reaches entries through `Session` methods,
  which pass the session's user and audit each call. Authentication is
  still the master password; the owner check is authorisation and
  defence in depth (e.g. a vault copied into another user's directory,
  or an entry with a foreign owner introduced by an import bug).
- **Validation is allow-list based** and applied twice: on CLI input
  (before any password is requested) and on every entry decoded from a
  vault file. Limits: title 1–100, username ≤ 256, password 1–1024,
  URL ≤ 2048 and `http(s)` only, notes ≤ 4096; no control characters
  (notes may contain newline/tab); text is NFC-normalised; owner names
  match `[A-Za-z0-9._-]{1,32}`.
- **Audit log** is JSON Lines next to the vault (`vault.log`, `0600`).
  Only allow-listed fields are written and entries are identified by
  UUID, so titles/usernames/URLs never reach the log.
- **Memory hardening:** core dumps disabled at start-up
  (`RLIMIT_CORE=0`, plus `PR_SET_DUMPABLE=0` on Linux); the session key
  is `mlock`ed (best effort) and wiped on lock and on master-password
  change.
- **Unexpected exceptions** are caught at the top level and reported
  generically (exit code 2); only the exception *type* is logged.

## 5. Final submission

Small hardening changes only; the crypto scheme and vault format (v2)
are unchanged.

1. **Audit log hardening.** The log is opened with `O_NOFOLLOW` (where
   the OS has it) and written through that same file descriptor, so a
   planted `vault.log` symlink cannot redirect writes; if the open
   fails, the CLI prints the generic "could not open the audit log"
   warning and continues without logging. Every record now carries a
   random per-invocation `session_id` (uuid4 hex), added to the field
   allow-list.
2. **Vault file ownership / symlink check (POSIX).** Before reading,
   `load_envelope` refuses a vault that is a symlink (`os.lstat`) or
   whose `st_uid` differs from `os.getuid()`, raising a generic
   `StorageError`; `unlock` logs `access_denied` (reason `vault_file`).
   The file is then opened with `O_NOFOLLOW`. Skipped on Windows.
3. **Clipboard minimum timeout.** `--clear-after` is now 5–600 s
   (previously 0–600 with 0 disabling auto-clear); auto-clear can no
   longer be turned off.
4. **Master password strength.** `zxcvbn` is a dependency; after the
   existing length/repetition rules, a zxcvbn score below 3 is rejected
   with zxcvbn's generic feedback warning (never the password). Only
   the first 72 characters are scored (zxcvbn's input limit), which
   gives a lower bound on strength.

Measured KDF cost is in [`benchmark.md`](benchmark.md)
(`scripts/benchmark_kdf.py`).

## 6. Open questions / future work

- Whether to support a short-lived unlocked daemon (would reopen the
  "long-lived key in memory" tradeoffs in the threat model). The
  process-per-command model currently makes auto-lock implicit.
- Whether to add an optional password-strength check for stored entries
  themselves, not just the master password.
- Backup/export format (would need its own threat model).
