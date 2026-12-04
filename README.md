# Secure Password Manager

A local-first, offline CLI password manager, built as coursework for
*Secure Programming* (ICS0022). This repository is the **Final submission**
(version 1.0.0). Start with the
[user manual](docs/user-manual.md); [test results](docs/test-results.md)
records the pytest, bandit, pip-audit and manual security-check results.

## Scope

In scope:
- A local CLI tool (no network, no sync); one vault per user, with the
  owner enforced on every record operation.
- Master-password-derived encryption of a vault file on disk
  (Argon2id → AES-256-GCM).
- Basic CRUD on password entries (add / get / show / list / delete).

Explicitly out of scope (see `docs/threat-model.md`):
- Multi-device sync.
- Protection against a fully compromised OS/kernel.
- Browser integration / autofill.

Full design detail:
- [`docs/architecture.md`](docs/architecture.md) — module breakdown and data flow.
- [`docs/threat-model.md`](docs/threat-model.md) — threats, mitigations and implementation status.
- [`docs/design-decisions.md`](docs/design-decisions.md) — vault format and crypto scheme.
- [`docs/user-manual.md`](docs/user-manual.md) — installation, every command, exit codes, audit log, troubleshooting.
- [`docs/test-results.md`](docs/test-results.md) — test, static-analysis, dependency-audit and manual-check results.
- [`docs/benchmark.md`](docs/benchmark.md) — Argon2id timing on the development machine.

## Commands

| Command | Status | Description |
|---|---|---|
| `pwmanager init` | working | Create a new, empty vault, prompting for a master password (min. 12 chars, zxcvbn score ≥ 3) |
| `pwmanager add <title>` | working | Add an entry; its password is prompted (twice), never passed as an argument |
| `pwmanager add <title> --generate` | working | Add an entry with a random password (`--length N`, default 20) |
| `pwmanager get <title>` | working | Copy the password to the clipboard; always cleared after 20 s (`--clear-after N`, 5–600 s; cannot be disabled) |
| `pwmanager show <title>` | working | Show username/URL/notes/timestamps — password is masked |
| `pwmanager list` | working | List entry titles |
| `pwmanager delete <title>` | working | Remove an entry (asks for confirmation; `-y` to skip) |
| `pwmanager edit <title>` | working | Change `--new-title`, `--username`, `--url`, `--notes`; `--password` (prompted) or `--generate` |
| `pwmanager change-master` | working | Change the master password; the vault is re-encrypted with a new salt and key |

**Passwords are never printed to the terminal.** There is deliberately
no `--show`/`--reveal` option. Every command that reads the vault asks
for the master password; the vault is decrypted only if it is correct
(3 attempts per command). On Linux/macOS a vault file that is a symlink
or owned by another OS user is refused.

**Users.** Every vault has an owner (`--user NAME`, default: your OS
login name). Only the owner can unlock it, and each entry operation checks
that the entry belongs to the acting user.

**Input validation.** All fields are validated before use: title 1–100
chars, username ≤ 256, password ≤ 1024, URL must be `http(s)://` (≤ 2048),
notes ≤ 4096; control characters are rejected (notes may contain
newlines).

**Audit log.** Security events (unlock success/failure, entry
added/viewed/copied/updated/deleted, access denied, errors) are written
as JSON Lines to a file next to the vault (`vault.json` → `vault.log`,
permissions `0600`, symlinks refused). Each record carries a random
per-run `session_id`. Passwords, titles, usernames and URLs are never
logged; entries are identified by a random UUID. See the
[user manual](docs/user-manual.md#6-audit-log) for the format.

## Build & run (clean machine)

Requires **Python 3.10+** and `git`. No other system packages are
needed to build, run and test.

```bash
git clone <this-repo-url> password-manager
cd password-manager

python3 -m venv .venv
source .venv/bin/activate            # Windows (PowerShell): .venv\Scripts\Activate.ps1

pip install -r requirements.txt
pip install -e .                     # installs the `pwmanager` command

pwmanager --version
```

### Example session

```bash
pwmanager init                                   # choose a master password
pwmanager add "GitHub" --username alice --url https://github.com
pwmanager add "Email" --username alice@example.com --generate
pwmanager list
pwmanager show "GitHub"                          # password shown as ********
pwmanager edit "GitHub" --url https://github.com/login --password
pwmanager get "GitHub"                           # copied, cleared after 20 s
pwmanager delete "GitHub"
pwmanager change-master
```

By default the vault is `./vault.json` (git-ignored). Pass
`--vault /path/to/file.json` **before** the command to use another file,
e.g. `pwmanager --vault ~/secrets.json list`. `--user NAME` goes in the same
place.

### Clipboard support

`get` needs a clipboard backend (via `pyperclip`):

- **Windows / macOS:** works out of the box.
- **Linux:** install one of `xclip`, `xsel` (X11) or `wl-clipboard`
  (Wayland), e.g. `sudo apt install xclip`.
- **Headless / SSH without X:** `get` exits with an error instead of
  printing the password. All other commands work normally.

## Running the tests

```bash
pytest            # from the repository root, inside the venv
```

149 tests cover the crypto core (Argon2id determinism and parameter
bounds, AES-GCM round-trip, wrong key / tamper / AAD detection, nonce
uniqueness), vault seal/unseal and malformed-file handling, master
password authentication, **input-validation edge cases** (empty, too
long, control characters, escape sequences, bad URL schemes, NUL bytes,
Unicode normalisation), **per-user access control** on every record
operation, the **audit log** (expected events, no secrets, `0600`,
symlink refused, per-run `session_id`), the **master-password strength
policy** (zxcvbn), the **vault file owner/symlink check**,
**memory handling** (password/key buffers wiped on success and failure
paths, key wiped on lock and master change, core dumps disabled, `mlock`),
storage, and the CLI — including a check that no command ever outputs a
stored password and that unexpected errors print no traceback.

Manual security checks and the KDF benchmark are scripted:

```bash
python scripts/manual_security_checks.py      # 11 end-to-end checks, Markdown table
python scripts/benchmark_kdf.py               # Argon2id timing, Markdown table
```

Results: [`docs/test-results.md`](docs/test-results.md),
[`docs/benchmark.md`](docs/benchmark.md).

## Project layout

See the "Repository layout" section of
[`docs/architecture.md`](docs/architecture.md).

## Status

Final submission (v1.0.0): feature-complete and tested. Not
independently audited; not recommended for real secrets.