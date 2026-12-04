"""Scripted manual security checks against the real CLI.

Drives `pwmanager.cli.main` with real argv in a throw-away directory.
The only thing replaced is `getpass.getpass`, which answers from a
scripted queue (so a check fails loudly if the CLI asks for a password
it shouldn't). Production KDF parameters are used.

Usage (inside the venv, from the repository root):

    python scripts/manual_security_checks.py

Prints a Markdown table (expected vs actual, Pass/Fail) and exits 1 if
any check fails.
"""
from __future__ import annotations

import base64
import contextlib
import getpass
import io
import json
import os
import stat
import sys
import tempfile

from pwmanager import cli

MASTER = "orbit-lantern-quiver-mosaic-71"
ENTRY_PW = "Zq8!entry-secret-Kv3#"
USER = "alice"

_answers: list[str] = []


def _fake_getpass(prompt: str = "Password: ", stream=None) -> str:
    if not _answers:
        raise AssertionError(f"unexpected password prompt: {prompt!r}")
    return _answers.pop(0)


getpass.getpass = _fake_getpass


def run(vault: str, *argv: str, answers=(), user: str = USER) -> tuple[int, str, str, int]:
    """Run the CLI; return (exit code, stdout, stderr, unused answers)."""
    _answers[:] = list(answers)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(["--user", user, "--vault", vault, *argv])
        except SystemExit as exc:  # argparse errors
            code = exc.code
    left = len(_answers)
    _answers.clear()
    return code, out.getvalue(), err.getvalue(), left


def events(vault: str) -> list[dict]:
    with open(os.path.splitext(vault)[0] + ".log") as f:
        return [json.loads(line) for line in f]


def edit_envelope(src: str, dst: str, change) -> None:
    with open(src) as f:
        env = json.load(f)
    change(env)
    with open(dst, "w") as f:
        json.dump(env, f)
    os.chmod(dst, 0o600)


def flip_ciphertext_byte(env: dict) -> None:
    ct = bytearray(base64.b64decode(env["ciphertext"]))
    ct[len(ct) // 2] ^= 0x01
    env["ciphertext"] = base64.b64encode(bytes(ct)).decode()


def main() -> int:
    work = tempfile.mkdtemp(prefix="pwm-manual-")
    vault = os.path.join(work, "vault.json")
    results: list[tuple[str, str, str, bool]] = []

    def check(name: str, expected: str, actual: str, ok: bool) -> None:
        results.append((name, expected, actual, ok))

    # setup: a vault with one entry
    assert run(vault, "init", answers=[MASTER, MASTER])[0] == 0
    assert run(vault, "add", "GitHub", "--username", "alice",
               "--url", "https://github.com", answers=[MASTER, ENTRY_PW, ENTRY_PW])[0] == 0

    # 1. three wrong master passwords
    code, _, err, _ = run(vault, "list", answers=["wrong-1", "wrong-2", "wrong-3"])
    fails = [e for e in events(vault) if e["event"] == "unlock_failed"]
    check("3 wrong master passwords",
          "exit 1, generic error, 3 `unlock_failed` events",
          f"exit {code}, {'generic error' if 'Could not unlock' in err else repr(err)}, "
          f"{len(fails)} `unlock_failed` events",
          code == 1 and "Could not unlock" in err and len(fails) == 3)

    # 2. another --user
    code, _, err, left = run(vault, "list", answers=[MASTER], user="bob")
    denied = any(e["event"] == "access_denied" and e.get("user") == "bob" for e in events(vault))
    check("Other `--user` (bob) on alice's vault",
          "exit 1, access denied before any password prompt, `access_denied` logged",
          f"exit {code}, {'access denied' if 'Access denied' in err else repr(err)}, "
          f"prompted: {'no' if left == 1 else 'yes'}, logged: {denied}",
          code == 1 and "Access denied" in err and left == 1 and denied)

    # 3. javascript: URL
    code, _, err, left = run(vault, "add", "Evil", "--url", "javascript:alert(1)",
                             answers=[MASTER])
    check("`add --url javascript:alert(1)`",
          "exit 1, rejected by validation before unlocking",
          f"exit {code}, {'rejected' if 'http' in err else repr(err)}, "
          f"prompted: {'no' if left == 1 else 'yes'}",
          code == 1 and left == 1)

    # 4. stored secrets never in vault.json / vault.log
    counts = {}
    for name in ("vault.json", "vault.log"):
        with open(os.path.join(work, name), "rb") as f:
            data = f.read()
        counts[name] = sum(data.count(s.encode()) for s in (ENTRY_PW, MASTER))
    check("grep entry + master password in vault.json / vault.log",
          "0 / 0 occurrences",
          f"{counts['vault.json']} / {counts['vault.log']} occurrences",
          counts == {"vault.json": 0, "vault.log": 0})

    # 5. flipped ciphertext byte
    tampered = os.path.join(work, "tampered.json")
    edit_envelope(vault, tampered, flip_ciphertext_byte)
    code, _, err, _ = run(tampered, "list", answers=[MASTER] * 3)
    check("One ciphertext byte flipped",
          "exit 1, GCM tag check fails, nothing decrypted",
          f"exit {code}, {'could not unlock' if 'Could not unlock' in err else repr(err)}",
          code == 1 and "Could not unlock" in err)

    # 6. edited owner field (owner is bound into the GCM AAD)
    owned = os.path.join(work, "owner.json")
    edit_envelope(vault, owned, lambda env: env.__setitem__("owner", "mallory"))
    code, _, err, _ = run(owned, "list", answers=[MASTER] * 3, user="mallory")
    check("`owner` edited to mallory, opened as mallory with the correct password",
          "exit 1, decryption fails (owner is in AAD)",
          f"exit {code}, {'could not unlock' if 'Could not unlock' in err else repr(err)}",
          code == 1 and "Could not unlock" in err)

    # 7. absurd memory_cost
    huge = os.path.join(work, "huge.json")
    edit_envelope(vault, huge, lambda env: env["kdf"].__setitem__("memory_cost", 100_000_000))
    code, _, err, left = run(huge, "list", answers=[MASTER])
    check("`kdf.memory_cost` = 100000000",
          "exit 1, rejected before any key derivation / prompt",
          f"exit {code}, {'rejected' if 'out of the accepted range' in err else repr(err)}, "
          f"prompted: {'no' if left == 1 else 'yes'}",
          code == 1 and "out of the accepted range" in err and left == 1)

    # 8. show masks the password
    code, out, err, _ = run(vault, "show", "GitHub", answers=[MASTER])
    check("`show GitHub`",
          f"exit 0, password shown as `{cli.MASK}`, cleartext absent",
          f"exit {code}, masked: {cli.MASK in out}, cleartext present: "
          f"{ENTRY_PW in out + err}",
          code == 0 and cli.MASK in out and ENTRY_PW not in out + err)

    # 9. file modes
    modes = {n: oct(stat.S_IMODE(os.stat(os.path.join(work, n)).st_mode))
             for n in ("vault.json", "vault.log")}
    check("File modes of vault.json / vault.log",
          "0o600 / 0o600",
          f"{modes['vault.json']} / {modes['vault.log']}",
          os.name != "posix" or set(modes.values()) == {"0o600"})

    # 10. symlinked vault (final-submission check)
    link = os.path.join(work, "link.json")
    os.symlink(vault, link)
    code, _, err, left = run(link, "list", answers=[MASTER])
    check("Vault path is a symlink",
          "exit 1, refused before any password prompt",
          f"exit {code}, {'refused' if 'regular file owned by you' in err else repr(err)}, "
          f"prompted: {'no' if left == 1 else 'yes'}",
          code == 1 and "regular file owned by you" in err and left == 1)

    # 11. session_id on every audit record
    ids = {e.get("session_id") for e in events(vault)}
    check("Audit records carry a per-run `session_id`",
          "every record has one; distinct per CLI run",
          f"missing: {None in ids}, distinct ids: {len(ids - {None})}",
          None not in ids and len(ids) > 1)

    print("| # | Case | Expected | Actual | Result |")
    print("|---|---|---|---|---|")
    for i, (name, expected, actual, ok) in enumerate(results, 1):
        print(f"| {i} | {name} | {expected} | {actual} | {'Pass' if ok else 'FAIL'} |")
    passed = sum(ok for *_, ok in results)
    print(f"\n{passed}/{len(results)} checks passed.")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
