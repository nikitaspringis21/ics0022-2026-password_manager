"""Structured audit log: key events recorded, secrets never written."""
import json
import os
import stat

import pytest

from pwmanager import audit, cli
from tests.conftest import MASTER, USER

ENTRY_PW = "Entry-Pa55word-zq81"


def _events(vault_path):
    with open(audit.log_path_for(vault_path)) as f:
        return [json.loads(line) for line in f]


@pytest.fixture
def run(new_vault, prompts):
    def _run(*argv, master=MASTER, user=USER, then=()):
        prompts.extend([master, *then])
        return cli.main(["--user", user, "--vault", new_vault, *argv])
    return _run


def test_key_events_logged_as_json(new_vault, prompts, run, monkeypatch):
    assert run("add", "GitHub", "--username", "octocat", "--notes", "private note",
               then=[ENTRY_PW, ENTRY_PW]) == 0
    assert run("show", "GitHub") == 0
    monkeypatch.setattr("builtins.input", lambda p: "y")
    assert run("delete", "GitHub") == 0
    assert run("list", master="wrong-0", then=["wrong-1", "wrong-2"]) == 1
    assert run("list", user="bob") == 1

    assert "internal_error" not in [e["event"] for e in _events(new_vault)]
    events = [e["event"] for e in _events(new_vault)]
    for expected in ("unlock_success", "entry_added", "entry_viewed", "entry_deleted",
                     "unlock_failed", "access_denied", "command_failed"):
        assert expected in events
    for e in _events(new_vault):
        assert {"ts", "level", "event"} <= set(e)
        assert set(e) <= {"ts", "level", *audit.ALLOWED_FIELDS}


def test_log_never_contains_secrets_or_entry_data(new_vault, prompts, run):
    assert run("add", "GitHub", "--username", "octocat", "--url", "https://github.com",
               "--notes", "n0tes", then=[ENTRY_PW, ENTRY_PW]) == 0
    assert run("show", "GitHub") == 0
    with open(audit.log_path_for(new_vault)) as f:
        text = f.read()
    for secret in (ENTRY_PW, MASTER, "GitHub", "octocat", "github.com", "n0tes"):
        assert secret not in text


def test_unknown_fields_are_dropped(tmp_path):
    path = str(tmp_path / "v.json")
    audit.configure(path)
    audit.event("x", user="alice", password="leak", title="leak")
    audit.close()
    (e,) = _events(path)
    assert "leak" not in json.dumps(e)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_log_file_is_owner_only(new_vault, run):
    run("list")
    assert stat.S_IMODE(os.stat(audit.log_path_for(new_vault)).st_mode) == 0o600


@pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs O_NOFOLLOW")
def test_symlinked_log_is_refused(new_vault, prompts, capsys, tmp_path):
    target = tmp_path / "elsewhere.txt"
    target.write_text("untouched\n")
    log = audit.log_path_for(new_vault)
    os.symlink(target, log)
    prompts.append(MASTER)
    assert cli.main(["--user", USER, "--vault", new_vault, "list"]) == 0  # still works
    assert "could not open the audit log" in capsys.readouterr().err
    assert target.read_text() == "untouched\n"
    assert os.path.islink(log)


def test_session_id_is_constant_within_one_run(new_vault, run):
    run("list", then=[])
    run("list", master="wrong-0", then=["wrong-1", "wrong-2"])
    events = _events(new_vault)
    first_run = [e for e in events if e["event"] == "unlock_success"][-1]["session_id"]
    second_run = {e["session_id"] for e in events if e["event"] in ("unlock_failed",
                                                                   "command_failed")}
    assert len(first_run) == 32 and int(first_run, 16) >= 0
    assert len(second_run) == 1 and first_run not in second_run
    # every record written by a CLI run carries one
    assert all(e.get("session_id") for e in events)


def test_secrets_never_logged_with_session_id(new_vault, prompts, run):
    assert run("add", "GitHub", "--username", "octocat", then=[ENTRY_PW, ENTRY_PW]) == 0
    events = _events(new_vault)
    add_run = {e["session_id"] for e in events if e["event"] in ("unlock_success", "entry_added")}
    assert len(add_run) == 1
    text = json.dumps(events)
    for secret in (ENTRY_PW, MASTER, "GitHub", "octocat"):
        assert secret not in text
