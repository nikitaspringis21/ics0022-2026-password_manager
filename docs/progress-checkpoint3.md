# Progress Note — Checkpoint 3 (Week 12)

**Status:** feature-complete. 131 automated tests, all passing
(`pytest`). Draft report: [`report-draft.md`](report-draft.md).

## Requirement checklist

| Requirement | Status | Where / how |
|---|---|---|
| Secure memory handling completed | Done | `crypto/memutil.py`: `zero()`, best-effort `mlock()`/`munlock()` of the session key, `disable_core_dumps()` (`RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0` on Linux) called at CLI start. `vault/session.py`: master password and keys live in `bytearray`s and are zeroed on success, wrong-password and exception paths; `lock()` wipes the key and drops decrypted entries; `change_master_password()` wipes the old key. Limit: Python `str` copies (accepted, see report §3.3). |
| Full input validation and sanitisation on all fields | Done | `validation.py` (allow-list: type, length, character class, NFC normalisation, `http(s)` URLs only, owner-name regex, master-password length cap). Applied on CLI input before any password prompt, inside `Vault.add_entry`/`update_entry`, and on every entry loaded from disk (`Entry.from_dict`). Numeric options (`--length`, `--clear-after`) are range-checked by argparse. Output is still sanitised (`cli.safe`) as a second layer. |
| Structured logging of key events and secure error handling | Done | `audit.py`: JSON-Lines log next to the vault (`vault.log`, `0600`), allow-listed fields only, entries identified by UUID. Events: `vault_created`, `unlock_success`, `unlock_failed`, `access_denied`, `entry_added/viewed/copied/updated/deleted`, `entries_listed`, `master_password_changed`, `command_failed`, `internal_error`. `cli.main` maps known errors to generic messages (exit 1) and catches everything else without a traceback (exit 2), logging only the exception type. |
| Per-user access control on every record operation | Done | Vault format v2: `owner` in the header (bound as AES-GCM AAD) and on every entry. `Vault.add_entry/get_entry/update_entry/delete_entry/list_titles` all take the acting user and raise `AccessDeniedError` for a non-owner; the CLI only reaches entries via `Session` methods, which pass `session.user` and audit each call. `unlock()` refuses a non-owner before prompting. `--user` selects the user (default: OS login). |
| Tests incl. input-validation edge cases and memory-handling checks | Done | New: `test_validation.py` (41 cases), `test_access_control.py`, `test_audit.py`, `test_memory.py`, extra CLI tests (edit, change-master, range checks, no-traceback). Total 131 passing. |
| Draft report (Introduction, Implementation, Security Analysis, Conclusion) | Done | [`report-draft.md`](report-draft.md) |

## Other changes since Checkpoint 2

- New commands: `edit` and `change-master` (both planned in CP2).
- Argon2id tuned to 256 MiB / t=4 / p=4 after benchmarking (OWASP
  baseline took only ~0.03 s on the dev machine).
- Bugs found while writing tests: (1) the owner-name regex used
  `re.match` + `$`, which accepts a trailing newline (`"bob\n"`), now
  `fullmatch`; (2) `update_entry(title=...)` clashed with the `title`
  field being edited, now positional-only parameters.
- Static analysis: `bandit -r src` → 0 medium/high, 2 low (both false
  positives: a `"x"` placeholder password used to validate the other
  fields before unlocking, and a length constant). `pip-audit` → no known
  vulnerabilities in dependencies.

## Remaining for the final submission

- Finish and polish the report (figures, final benchmark table).
- Optional: zxcvbn-based master-password strength estimate.
