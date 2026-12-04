# User manual — pwmanager 1.0.0

`pwmanager` is a local, offline command-line password manager. Your
entries are stored in one encrypted file (the *vault*), protected by a
master password (Argon2id key derivation, AES-256-GCM encryption). Nothing
is ever sent over the network.

Contents: [Installation](#1-installation) · [Clipboard requirements](#2-clipboard-requirements) ·
[Global options](#3-global-options---vault-and---user) · [Commands](#4-commands) ·
[Exit codes](#5-exit-codes) · [Audit log](#6-audit-log) ·
[Security notes](#7-security-notes) · [Troubleshooting](#8-troubleshooting)

## 1. Installation

Requirements: **Python 3.10 or newer** and `git`.

```bash
git clone <this-repo-url> password-manager
cd password-manager

python3 -m venv .venv
source .venv/bin/activate            # Windows (PowerShell): .venv\Scripts\Activate.ps1
                                     # Windows (cmd):        .venv\Scripts\activate.bat
pip install -r requirements.txt
pip install -e .                     # installs the `pwmanager` command

pwmanager --version                  # -> pwmanager 1.0.0
```

The `pwmanager` command is only available while the virtual environment
is active (`source .venv/bin/activate` in each new terminal).

To run the test suite: `pytest` from the repository root.

## 2. Clipboard requirements

Only `pwmanager get` uses the clipboard (through `pyperclip`).

| OS | What you need |
|---|---|
| Windows | Nothing extra. |
| macOS | Nothing extra (uses `pbcopy` / `pbpaste`). |
| Linux, X11 | `xclip` or `xsel`, e.g. `sudo apt install xclip`. |
| Linux, Wayland | `wl-clipboard`, e.g. `sudo apt install wl-clipboard`. |
| Headless / SSH without a display | No clipboard: `get` exits with an error. It never falls back to printing the password. All other commands work. |

## 3. Global options: `--vault` and `--user`

Global options go **before** the command name:

```bash
pwmanager --vault ~/secrets.json --user alice list
```

| Option | Default | Meaning |
|---|---|---|
| `--vault PATH` | `vault.json` in the current directory | Vault file to use. The audit log is written next to it (`secrets.json` → `secrets.log`). |
| `--user NAME` | your OS login name (or `user` if that name is not valid) | Vault owner. A vault can only be unlocked by its owner, and every entry operation checks that the entry belongs to this user. Names: 1–32 letters, digits, `.`, `_`, `-`. |
| `--version` | | Print the version and exit. |
| `-h`, `--help` | | Help; also works per command (`pwmanager get --help`). |

Every command that reads the vault asks for the master password
(hidden input). You get **3 attempts** per command.

## 4. Commands

In the examples below, `<hidden>` marks a prompt where your typing is
not shown. The outputs are real outputs of version 1.0.0.

### `init`: create a new vault

```text
$ pwmanager init
Creating a new vault at 'vault.json'.
Choose a master password of at least 12 characters. It cannot be recovered if lost.
Master password: <hidden>
Confirm master password: <hidden>
Initialised a new vault at 'vault.json'.
```

Master password rules: at least 12 characters, not overly repetitive,
and rated at least "3 / 4" by the zxcvbn strength estimator. A
passphrase of 4–5 random words is the easiest way to pass. A weak choice
is rejected with a hint, never echoing the password:

```text
Error: Master password is too weak: This is similar to a commonly used password. Try a passphrase of several random words.
```

`init` refuses to overwrite an existing vault. **The master password
cannot be recovered**: if you lose it, the vault cannot be decrypted.

### `add`: add an entry

```text
$ pwmanager add GitHub --username alice --url https://github.com
Master password: <hidden>
Password for 'GitHub': <hidden>
Confirm password: <hidden>
Added 'GitHub'.

$ pwmanager add Email --username alice@example.com --generate
Master password: <hidden>
Added 'Email' with a generated password (use `get` to copy it).
```

| Option | Meaning |
|---|---|
| `TITLE` | Unique name of the entry, 1–100 characters. |
| `--username U` | Up to 256 characters. |
| `--url URL` | Must start with `http://` or `https://` (≤ 2048 chars). `javascript:`, `file:` and so on are rejected. |
| `--notes TEXT` | Non-secret notes, ≤ 4096 characters (see [Security notes](#7-security-notes)). |
| `--generate` | Generate a random password (letters, digits, symbols) instead of prompting. |
| `--length N` | Length for `--generate`, 12–128, default 20. |

The entry password is always prompted (twice), never given as an
argument. Invalid fields are rejected *before* the master password is
asked for.

### `list`: list entry titles

```text
$ pwmanager list
Master password: <hidden>
Email
GitHub
```

Prints `(vault is empty)` if there are no entries.

### `show`: show an entry (password masked)

```text
$ pwmanager show GitHub
Master password: <hidden>
Title:     GitHub
Username:  alice
Password:  ********
URL:       https://github.com
Notes:
Created:   2026-12-04T14:31:48.655508+00:00
Updated:   2026-12-04T14:31:48.655510+00:00
```

The password is **always** masked. There is no `--reveal` option.

### `get`: copy a password to the clipboard

```text
$ pwmanager get GitHub
Master password: <hidden>
Password copied to the clipboard. It will be cleared in 20s (press Ctrl+C to clear now).
Clipboard cleared.
```

| Option | Meaning |
|---|---|
| `--clear-after SECONDS` | Clear the clipboard after 5–600 seconds (default 20). Auto-clear cannot be disabled. |

The command waits in the foreground until the clipboard is cleared;
press **Ctrl+C** to clear it immediately. It only clears the clipboard
if it still holds this password, so it won't wipe something you copied
in the meantime. The vault key is dropped from memory before the wait
starts.

```text
$ pwmanager get GitHub --clear-after 3
usage: pwmanager get [-h] [--clear-after SECONDS] title
pwmanager get: error: argument --clear-after: must be between 5 and 600
```

### `edit`: change an entry

```text
$ pwmanager edit GitHub --url https://github.com/login --password
Master password: <hidden>
Password for 'GitHub': <hidden>
Confirm password: <hidden>
Updated 'GitHub' (password, url).
```

Options: `--new-title T`, `--username U`, `--url URL`, `--notes TEXT`,
and either `--password` (prompt for a new password) or `--generate`
(with optional `--length N`). At least one change is required. The
same validation rules as `add` apply.

### `delete`: remove an entry

```text
$ pwmanager delete Email
Master password: <hidden>
Delete 'Email'? This cannot be undone [y/N]: y
Deleted 'Email'.
```

`-y` / `--yes` skips the confirmation. Any answer other than `y`/`yes`
cancels (exit code 1).

### `change-master`: change the master password

```text
$ pwmanager change-master
Master password: <hidden>
Choose a new master password of at least 12 characters.
New master password: <hidden>
Confirm master password: <hidden>
Master password changed; the vault was re-encrypted with a new key.
```

The vault is re-encrypted under a key derived with a fresh random salt.
The same strength rules as `init` apply.

## 5. Exit codes

| Code | Meaning | Example |
|---|---|---|
| `0` | Success. | Any successful command. |
| `1` | Expected failure: wrong master password (after 3 tries), access denied, invalid input, entry not found, missing / corrupted / unsafe vault file, no clipboard, cancelled delete. A one-line `Error: ...` is printed to stderr. | `Error: Could not unlock vault: wrong master password, or the vault file is corrupted/tampered with.` |
| `2` | Command-line usage error (unknown option, out-of-range number; printed by argparse), **or** an unexpected internal error. Internal errors print only a generic message, never a traceback, because a traceback could contain secrets. | `Error: an unexpected internal error occurred (details withheld for security).` |
| `130` | Interrupted with Ctrl+C (or end of input) at a prompt. Prints `Aborted.` | |

## 6. Audit log

Security-relevant events are appended to a log file **next to the
vault**, with the same name and a `.log` extension (`vault.json` →
`vault.log`). The file is created with mode `0600` (owner read/write
only) and is git-ignored.

Format: **JSON Lines**, one object per line, for example:

```json
{"ts": "2026-12-04T14:31:54.770695+00:00", "level": "INFO", "event": "unlock_success", "session_id": "4975c5ba809747d5b6dc422e93836b75", "user": "alice", "outcome": "success", "attempt": 1}
```

| Field | Meaning |
|---|---|
| `ts` | UTC timestamp (ISO 8601). |
| `level` | `INFO`, `WARNING` or `ERROR`. |
| `event` | `vault_created`, `unlock_success`, `unlock_failed`, `access_denied`, `entry_added`, `entry_viewed` (show), `entry_copied` (get), `entry_updated`, `entry_deleted`, `entries_listed`, `master_password_changed`, `command_failed`, `internal_error`. |
| `session_id` | Random ID, the same for every record written by one `pwmanager` invocation. Use it to group the events of one run. |
| `user` | The acting `--user`. |
| `entry_id` | Random UUID of the entry (never its title). |
| `outcome`, `reason`, `attempt`, `error_type` | Result; operation or changed *field names*; attempt number (1–3); exception class name. |

Only these fields are ever written. Passwords, titles, usernames, URLs
and notes are **never** logged. If the log cannot be opened (for
example, `vault.log` is a symlink, which is refused), `pwmanager` prints
`Warning: could not open the audit log.` and continues without logging.

Useful queries:

```bash
grep '"unlock_failed"' vault.log                   # failed unlock attempts
grep '"session_id": "4975c5ba' vault.log           # everything from one run
```

## 7. Security notes

- **Passwords are never printed.** `show` masks them and `get` uses the
  clipboard. Neither the master password nor entry passwords can be passed
  as command-line arguments or environment variables. They are only
  entered at hidden prompts.
- **Don't put secrets in `--notes`, `--username`, `--url` or titles.**
  Command-line arguments are visible in your shell history (`~/.bash_history`,
  `~/.zsh_history`) and to other local users via the process list while
  the command runs. They are encrypted inside the vault, but not in your
  history.
- **Back up `vault.json`** (it is encrypted, so a copy is safe to store).
  Without the master password, a backup is useless.
- **Keep the vault private.** The vault and log are created with mode `0600`.
  `pwmanager` warns if the vault is readable by others (`chmod 600
  vault.json` fixes it). On Linux/macOS it **refuses** a vault file that is
  a symlink or owned by another OS user.
- **Tampering is detected.** Any change to the vault file (ciphertext, owner,
  KDF parameters) makes unlocking fail, instead of loading modified data.
- **Clipboard.** Other programs on your machine (and clipboard-history
  tools) can read the clipboard while the password is on it. Keep
  `--clear-after` short and disable clipboard history for sensitive use.
- **Not protected against:** malware or a compromised OS on your machine,
  keyloggers, or someone with access to your unlocked session.

## 8. Troubleshooting

| Message / symptom | Cause and fix |
|---|---|
| `pwmanager: command not found` | The virtual environment isn't active. Run `source .venv/bin/activate` (or `pip install -e .` if it was never installed). |
| ``Error: No vault found at 'vault.json'. Run `pwmanager init` first, or pass --vault PATH.`` | You are in a different directory than the vault, or forgot `--vault`. Global options go before the command: `pwmanager --vault ~/v.json list`. |
| `Error: Access denied: this vault belongs to another user.` | The vault's owner differs from `--user` (which defaults to your OS login name). Pass the correct `--user NAME`. |
| `Error: Could not unlock vault: wrong master password, or the vault file is corrupted/tampered with.` | Wrong master password three times, or the file was modified. Restore from a backup if you are sure of the password. |
| `Error: Refusing to open the vault file: it must be a regular file owned by you.` | The vault path is a symlink or belongs to another OS user. Use the real file path, or fix the ownership (`chown`). |
| `Error: Vault file is corrupted or unsupported: ...` | The file header (KDF parameters, version) is invalid or out of range. Restore from a backup. |
| ``Warning: 'vault.json' is readable by other users; run `chmod 600 vault.json`.`` | Permissions were changed (e.g. by a copy). Run the suggested `chmod`. |
| `Warning: could not open the audit log.` | The `.log` file is a symlink, a directory or not writable. Remove or fix it; the command still runs, unlogged. |
| `Error: No clipboard available. ...` | No clipboard backend. Install one (see [section 2](#2-clipboard-requirements)), or use a desktop session. |
| `Error: Master password is too weak: ...` | Choose a longer passphrase of random words. |
| `Error: an unexpected internal error occurred (details withheld for security).` (exit 2) | A bug. The audit log records the exception type (`internal_error`). Please report it together with that log line. |
| `get` seems to hang | It is waiting to clear the clipboard. Press Ctrl+C to clear it immediately. |
