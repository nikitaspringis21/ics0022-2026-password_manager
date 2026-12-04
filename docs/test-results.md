# Test results

Final submission, pwmanager **1.0.0**. Recorded on **2026-12-04** on
macOS 14.1 (arm64, Apple M-series), CPython 3.10.5, in a fresh virtual
environment (`pip install -r requirements.txt && pip install -e .`).

| Component | Version |
|---|---|
| pytest | 9.2.0 |
| bandit | 1.9.4 |
| pip-audit | 2.10.1 |
| cryptography | 51.0.1 |
| argon2-cffi | 25.1.0 |
| pyperclip | 1.11.0 |
| zxcvbn | 4.5.0 |

## Summary

| Check | Result |
|---|---|
| `pytest -v` | **149 passed in 1.72s**, 0 failed, 0 skipped |
| `bandit -r src` | 0 high, 0 medium, 2 low: both false positives (explained below) |
| `pip-audit -r requirements.txt` | No known vulnerabilities found |
| `scripts/manual_security_checks.py` | 11/11 Pass |

## 1. Unit and integration tests (`pytest -v`)

Per-file counts:

| File | Tests |
|---|---|
| `tests/test_access_control.py` | 17 |
| `tests/test_audit.py` | 7 |
| `tests/test_cipher.py` | 5 |
| `tests/test_cli.py` | 29 |
| `tests/test_kdf.py` | 11 |
| `tests/test_memory.py` | 8 |
| `tests/test_session.py` | 14 |
| `tests/test_storage.py` | 7 |
| `tests/test_validation.py` | 41 |
| `tests/test_vault_roundtrip.py` | 10 |
| **Total** | **149** |

<details>
<summary>Full <code>pytest -v</code> output</summary>

```text
============================= test session starts ==============================
platform darwin -- Python 3.10.5, pytest-9.2.0, pluggy-1.7.0 -- .venv/bin/python3
rootdir: .
configfile: pyproject.toml
testpaths: tests
plugins: platformdirs-4.12.4
collecting ... collected 149 items

tests/test_access_control.py::test_non_owner_denied_on_every_operation[<lambda>0] PASSED [  0%]
tests/test_access_control.py::test_non_owner_denied_on_every_operation[<lambda>1] PASSED [  1%]
tests/test_access_control.py::test_non_owner_denied_on_every_operation[<lambda>2] PASSED [  2%]
tests/test_access_control.py::test_non_owner_denied_on_every_operation[<lambda>3] PASSED [  2%]
tests/test_access_control.py::test_non_owner_denied_on_every_operation[<lambda>4] PASSED [  3%]
tests/test_access_control.py::test_non_owner_denied_on_every_operation[<lambda>5] PASSED [  4%]
tests/test_access_control.py::test_foreign_entry_denied_even_in_own_vault[<lambda>0] PASSED [  4%]
tests/test_access_control.py::test_foreign_entry_denied_even_in_own_vault[<lambda>1] PASSED [  5%]
tests/test_access_control.py::test_foreign_entry_denied_even_in_own_vault[<lambda>2] PASSED [  6%]
tests/test_access_control.py::test_list_only_shows_own_entries PASSED    [  6%]
tests/test_access_control.py::test_add_sets_owner_to_acting_user PASSED  [  7%]
tests/test_access_control.py::test_other_user_cannot_unlock PASSED       [  8%]
tests/test_access_control.py::test_owner_field_tampering_detected PASSED [  8%]
tests/test_access_control.py::test_owner_in_aad PASSED                   [  9%]
tests/test_access_control.py::test_session_operations_use_session_user PASSED [ 10%]
tests/test_access_control.py::test_unsafe_vault_file_denied_and_logged[symlink] PASSED [ 10%]
tests/test_access_control.py::test_unsafe_vault_file_denied_and_logged[other_uid] PASSED [ 11%]
tests/test_audit.py::test_key_events_logged_as_json PASSED               [ 12%]
tests/test_audit.py::test_log_never_contains_secrets_or_entry_data PASSED [ 12%]
tests/test_audit.py::test_unknown_fields_are_dropped PASSED              [ 13%]
tests/test_audit.py::test_log_file_is_owner_only PASSED                  [ 14%]
tests/test_audit.py::test_symlinked_log_is_refused PASSED                [ 14%]
tests/test_audit.py::test_session_id_is_constant_within_one_run PASSED   [ 15%]
tests/test_audit.py::test_secrets_never_logged_with_session_id PASSED    [ 16%]
tests/test_cipher.py::test_roundtrip PASSED                              [ 16%]
tests/test_cipher.py::test_wrong_key_fails PASSED                        [ 17%]
tests/test_cipher.py::test_tampered_ciphertext_fails PASSED              [ 18%]
tests/test_cipher.py::test_tampered_aad_fails PASSED                     [ 18%]
tests/test_cipher.py::test_fresh_nonce_every_seal PASSED                 [ 19%]
tests/test_cli.py::test_no_command_prints_the_password PASSED            [ 20%]
tests/test_cli.py::test_get_copies_then_clears_clipboard PASSED          [ 20%]
tests/test_cli.py::test_clear_after_bounds_accepted_and_always_clears[5] PASSED [ 21%]
tests/test_cli.py::test_clear_after_bounds_accepted_and_always_clears[600] PASSED [ 22%]
tests/test_cli.py::test_get_without_clipboard_fails_without_printing PASSED [ 22%]
tests/test_cli.py::test_show_flag_removed PASSED                         [ 23%]
tests/test_cli.py::test_wrong_master_password_exit_code PASSED           [ 24%]
tests/test_cli.py::test_generate PASSED                                  [ 24%]
tests/test_cli.py::test_delete_needs_confirmation PASSED                 [ 25%]
tests/test_cli.py::test_missing_vault_is_clean_error PASSED              [ 26%]
tests/test_cli.py::test_safe_strips_terminal_escapes PASSED              [ 26%]
tests/test_cli.py::test_generated_passwords_are_strong_and_unique PASSED [ 27%]
tests/test_cli.py::test_edit_fields_and_password PASSED                  [ 28%]
tests/test_cli.py::test_edit_rejects_invalid_value_and_keeps_entry PASSED [ 28%]
tests/test_cli.py::test_edit_with_nothing_to_change PASSED               [ 29%]
tests/test_cli.py::test_change_master_command PASSED                     [ 30%]
tests/test_cli.py::test_add_rejects_invalid_input_before_unlocking[argv0] PASSED [ 30%]
tests/test_cli.py::test_add_rejects_invalid_input_before_unlocking[argv1] PASSED [ 31%]
tests/test_cli.py::test_add_rejects_invalid_input_before_unlocking[argv2] PASSED [ 32%]
tests/test_cli.py::test_add_rejects_invalid_input_before_unlocking[argv3] PASSED [ 32%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv0] PASSED [ 33%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv1] PASSED [ 34%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv2] PASSED [ 34%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv3] PASSED [ 35%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv4] PASSED [ 36%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv5] PASSED [ 36%]
tests/test_cli.py::test_numeric_arguments_are_range_checked[argv6] PASSED [ 37%]
tests/test_cli.py::test_invalid_user_name_rejected PASSED                [ 38%]
tests/test_cli.py::test_unexpected_error_has_no_traceback PASSED         [ 38%]
tests/test_kdf.py::test_derive_is_deterministic_and_256_bit PASSED       [ 39%]
tests/test_kdf.py::test_different_salt_or_password_gives_different_key PASSED [ 40%]
tests/test_kdf.py::test_production_defaults_meet_owasp_baseline PASSED   [ 40%]
tests/test_kdf.py::test_params_roundtrip PASSED                          [ 41%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[memory_cost-1000000000] PASSED [ 42%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[memory_cost-8] PASSED [ 42%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[time_cost-0] PASSED [ 43%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[parallelism-1000] PASSED [ 44%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[time_cost-3] PASSED [ 44%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[algorithm-pbkdf2] PASSED [ 45%]
tests/test_kdf.py::test_out_of_range_or_malformed_params_rejected[salt-not base64!!] PASSED [ 46%]
tests/test_memory.py::test_master_password_and_key_wiped_after_init PASSED [ 46%]
tests/test_memory.py::test_buffers_wiped_after_failed_unlock PASSED      [ 47%]
tests/test_memory.py::test_password_buffer_wiped_after_successful_unlock PASSED [ 48%]
tests/test_memory.py::test_lock_clears_decrypted_entries PASSED          [ 48%]
tests/test_memory.py::test_change_master_wipes_old_key PASSED            [ 49%]
tests/test_memory.py::test_zero_only_affects_original_buffer PASSED      [ 50%]
tests/test_memory.py::test_core_dumps_disabled PASSED                    [ 51%]
tests/test_memory.py::test_mlock_is_best_effort PASSED                   [ 51%]
tests/test_session.py::test_unlock_with_correct_password PASSED          [ 52%]
tests/test_session.py::test_wrong_password_never_unlocks PASSED          [ 53%]
tests/test_session.py::test_retry_then_success PASSED                    [ 53%]
tests/test_session.py::test_lock_wipes_key_and_entries PASSED            [ 54%]
tests/test_session.py::test_weak_master_password_rejected[short] PASSED  [ 55%]
tests/test_session.py::test_weak_master_password_rejected[aaaaaaaaaaaaaaaa] PASSED [ 55%]
tests/test_session.py::test_common_master_password_rejected_by_zxcvbn[password12345] PASSED [ 56%]
tests/test_session.py::test_common_master_password_rejected_by_zxcvbn[qwertyuiop123] PASSED [ 57%]
tests/test_session.py::test_strong_passphrases_accepted[correct horse battery staple] PASSED [ 57%]
tests/test_session.py::test_strong_passphrases_accepted[orbit-lantern-quiver-mosaic-71] PASSED [ 58%]
tests/test_session.py::test_strong_passphrases_accepted[strong2] PASSED  [ 59%]
tests/test_session.py::test_mismatched_confirmation_rejected PASSED      [ 59%]
tests/test_session.py::test_init_refuses_to_overwrite PASSED             [ 60%]
tests/test_session.py::test_zero_wipes_original_buffer PASSED            [ 61%]
tests/test_storage.py::test_saved_file_is_owner_only PASSED              [ 61%]
tests/test_storage.py::test_atomic_write_leaves_no_temp_files PASSED     [ 62%]
tests/test_storage.py::test_missing_file PASSED                          [ 63%]
tests/test_storage.py::test_not_json PASSED                              [ 63%]
tests/test_storage.py::test_symlinked_vault_is_refused PASSED            [ 64%]
tests/test_storage.py::test_vault_owned_by_other_uid_is_refused PASSED   [ 65%]
tests/test_storage.py::test_ownership_check_skipped_off_posix PASSED     [ 65%]
tests/test_validation.py::test_bad_titles_rejected[] PASSED              [ 66%]
tests/test_validation.py::test_bad_titles_rejected[   ] PASSED           [ 67%]
tests/test_validation.py::test_bad_titles_rejected[title2] PASSED        [ 67%]
tests/test_validation.py::test_bad_titles_rejected[bad\x1b[2Jtitle] PASSED [ 68%]
tests/test_validation.py::test_bad_titles_rejected[nul\x00] PASSED       [ 69%]
tests/test_validation.py::test_bad_titles_rejected[tab\there] PASSED     [ 69%]
tests/test_validation.py::test_bad_titles_rejected[new\nline] PASSED     [ 70%]
tests/test_validation.py::test_bad_titles_rejected[rtl\u202eoverride] PASSED [ 71%]
tests/test_validation.py::test_bad_titles_rejected[123] PASSED           [ 71%]
tests/test_validation.py::test_bad_titles_rejected[None] PASSED          [ 72%]
tests/test_validation.py::test_title_is_stripped_and_normalised PASSED   [ 73%]
tests/test_validation.py::test_bad_urls_rejected[javascript:alert(1)] PASSED [ 73%]
tests/test_validation.py::test_bad_urls_rejected[file:///etc/passwd] PASSED [ 74%]
tests/test_validation.py::test_bad_urls_rejected[ftp://x.org] PASSED     [ 75%]
tests/test_validation.py::test_bad_urls_rejected[https://] PASSED        [ 75%]
tests/test_validation.py::test_bad_urls_rejected[http://exa mple.com] PASSED [ 76%]
tests/test_validation.py::test_bad_urls_rejected[example.com] PASSED     [ 77%]
tests/test_validation.py::test_bad_urls_rejected[url6] PASSED            [ 77%]
tests/test_validation.py::test_bad_urls_rejected[data:text/html,<script>] PASSED [ 78%]
tests/test_validation.py::test_good_urls_accepted[] PASSED               [ 79%]
tests/test_validation.py::test_good_urls_accepted[https://github.com] PASSED [ 79%]
tests/test_validation.py::test_good_urls_accepted[http://localhost:8080/login?x=1] PASSED [ 80%]
tests/test_validation.py::test_good_urls_accepted[HTTPS://EXAMPLE.ORG] PASSED [ 81%]
tests/test_validation.py::test_notes_allow_newlines_but_not_escapes PASSED [ 81%]
tests/test_validation.py::test_bad_passwords_rejected[] PASSED           [ 82%]
tests/test_validation.py::test_bad_passwords_rejected[a\x00b] PASSED     [ 83%]
tests/test_validation.py::test_bad_passwords_rejected[pw2] PASSED        [ 83%]
tests/test_validation.py::test_bad_passwords_rejected[None] PASSED       [ 84%]
tests/test_validation.py::test_bad_passwords_rejected[bytes] PASSED      [ 85%]
tests/test_validation.py::test_password_whitespace_preserved PASSED      [ 85%]
tests/test_validation.py::test_bad_user_names[] PASSED                   [ 86%]
tests/test_validation.py::test_bad_user_names[aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa] PASSED [ 87%]
tests/test_validation.py::test_bad_user_names[../bob] PASSED             [ 87%]
tests/test_validation.py::test_bad_user_names[al ice] PASSED             [ 88%]
tests/test_validation.py::test_bad_user_names[bob\n] PASSED              [ 89%]
tests/test_validation.py::test_bad_user_names[\u540d\u524d] PASSED       [ 89%]
tests/test_validation.py::test_bad_user_names[None] PASSED               [ 90%]
tests/test_validation.py::test_username_field_rejects_control_chars PASSED [ 91%]
tests/test_validation.py::test_error_message_never_contains_value PASSED [ 91%]
tests/test_validation.py::test_master_password_length_cap PASSED         [ 92%]
tests/test_validation.py::test_entry_from_dict_validates_untrusted_data PASSED [ 93%]
tests/test_vault_roundtrip.py::test_seal_unseal_roundtrip PASSED         [ 93%]
tests/test_vault_roundtrip.py::test_envelope_contains_no_plaintext PASSED [ 94%]
tests/test_vault_roundtrip.py::test_header_tampering_detected PASSED     [ 95%]
tests/test_vault_roundtrip.py::test_malformed_envelope_gives_vault_error[<lambda>0] PASSED [ 95%]
tests/test_vault_roundtrip.py::test_malformed_envelope_gives_vault_error[<lambda>1] PASSED [ 96%]
tests/test_vault_roundtrip.py::test_malformed_envelope_gives_vault_error[<lambda>2] PASSED [ 97%]
tests/test_vault_roundtrip.py::test_malformed_envelope_gives_vault_error[<lambda>3] PASSED [ 97%]
tests/test_vault_roundtrip.py::test_malformed_envelope_gives_vault_error[<lambda>4] PASSED [ 98%]
tests/test_vault_roundtrip.py::test_duplicate_and_empty_rejected PASSED  [ 99%]
tests/test_vault_roundtrip.py::test_delete_and_list PASSED               [100%]

============================= 149 passed in 1.72s ==============================
```

</details>

## 2. Static analysis (`bandit -r src`)

```text
Test results:
>> Issue: [B106:hardcoded_password_funcarg] Possible hardcoded password: 'x'
   Severity: Low   Confidence: Medium
   CWE: CWE-259 (https://cwe.mitre.org/data/definitions/259.html)
   More Info: https://bandit.readthedocs.io/en/1.9.4/plugins/b106_hardcoded_password_funcarg.html
   Location: src/pwmanager/cli.py:150:4
149	    # Validate the non-secret fields before asking for any password.
150	    Entry(title=args.title, username=args.username, password="x",
151	          url=args.url, notes=args.notes).validate()
152	    sess = _unlock(args)

--------------------------------------------------
>> Issue: [B105:hardcoded_password_string] Possible hardcoded password: '1024'
   Severity: Low   Confidence: Medium
   CWE: CWE-259 (https://cwe.mitre.org/data/definitions/259.html)
   More Info: https://bandit.readthedocs.io/en/1.9.4/plugins/b105_hardcoded_password_string.html
   Location: src/pwmanager/validation.py:25:4
24	    "username": 256,
25	    "password": 1024,
26	    "url": 2048,
27	    "notes": 4096,
28	}
29	MAX_MASTER_PASSWORD_LEN = 1024
30	ALLOWED_URL_SCHEMES = ("http", "https")
31	
32	

--------------------------------------------------

Code scanned:
	Total lines of code: 1099
	Total lines skipped (#nosec): 0
	Total potential issues skipped due to specifically being disabled (e.g., #nosec BXXX): 0

Run metrics:
	Total issues (by severity):
		Undefined: 0
		Low: 2
		Medium: 0
		High: 0
	Total issues (by confidence):
		Undefined: 0
		Low: 0
		Medium: 2
		High: 0
Files skipped (0):
```

Both findings are false positives and were already present (and
reviewed) at Checkpoint 3:

- **B106, `cli.py`:** `password="x"` is a placeholder used to run
  `Entry.validate()` on the *non-secret* fields (title, username, URL,
  notes) before the user is asked for any password. It is never stored
  or used as a credential.
- **B105, `validation.py`:** `"password": 1024` is the maximum *length*
  of an entry password in the field-limit table, not a password.

No `# nosec` suppressions are used.

## 3. Dependency audit (`pip-audit -r requirements.txt`)

Run on 2026-12-04 with pip-audit 2.10.1 against the PyPI advisory
database:

```text
No known vulnerabilities found
```

## 4. Manual security checks

Executed by [`scripts/manual_security_checks.py`](../scripts/manual_security_checks.py),
which drives the real CLI entry point (`pwmanager.cli.main`) with real
arguments in a temporary directory. Only `getpass.getpass` is replaced,
by a scripted answer queue; "prompted: no" means the queued master
password was left unused, i.e. the CLI refused *before* asking for it.
Production Argon2id parameters are used. Reproduce with:

```bash
python scripts/manual_security_checks.py
```

| # | Case | Expected | Actual | Result |
|---|---|---|---|---|
| 1 | 3 wrong master passwords | exit 1, generic error, 3 `unlock_failed` events | exit 1, generic error, 3 `unlock_failed` events | Pass |
| 2 | Other `--user` (bob) on alice's vault | exit 1, access denied before any password prompt, `access_denied` logged | exit 1, access denied, prompted: no, logged: True | Pass |
| 3 | `add --url javascript:alert(1)` | exit 1, rejected by validation before unlocking | exit 1, rejected, prompted: no | Pass |
| 4 | grep entry + master password in vault.json / vault.log | 0 / 0 occurrences | 0 / 0 occurrences | Pass |
| 5 | One ciphertext byte flipped | exit 1, GCM tag check fails, nothing decrypted | exit 1, could not unlock | Pass |
| 6 | `owner` edited to mallory, opened as mallory with the correct password | exit 1, decryption fails (owner is in AAD) | exit 1, could not unlock | Pass |
| 7 | `kdf.memory_cost` = 100000000 | exit 1, rejected before any key derivation / prompt | exit 1, rejected, prompted: no | Pass |
| 8 | `show GitHub` | exit 0, password shown as `********`, cleartext absent | exit 0, masked: True, cleartext present: False | Pass |
| 9 | File modes of vault.json / vault.log | 0o600 / 0o600 | 0o600 / 0o600 | Pass |
| 10 | Vault path is a symlink | exit 1, refused before any password prompt | exit 1, refused, prompted: no | Pass |
| 11 | Audit records carry a per-run `session_id` | every record has one; distinct per CLI run | missing: False, distinct ids: 6 | Pass |

11/11 checks passed.
