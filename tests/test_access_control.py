"""Per-user access control: every record operation checks ownership."""
import json
import os

import pytest

from pwmanager import audit, cli
from pwmanager.crypto.cipher import DecryptionError
from pwmanager.models import Entry
from pwmanager.vault import session as sessionmod
from pwmanager.vault.vault import AccessDeniedError, Vault, VaultError
from tests.conftest import MASTER, USER, fast_params


def _shared_vault():
    """A vault owned by alice that (e.g. via a buggy import) also holds an
    entry owned by bob. Bob's entry must stay unreachable for alice."""
    v = Vault(owner="alice")
    v.add_entry("alice", Entry(title="Mine", username="a", password="pw-a"))
    v.entries.append(Entry(title="Bobs", username="b", password="pw-b", owner="bob"))
    return v


@pytest.mark.parametrize("op", [
    lambda v: v.get_entry("bob", "Mine"),
    lambda v: v.delete_entry("bob", "Mine"),
    lambda v: v.update_entry("bob", "Mine", notes="x"),
    lambda v: v.list_titles("bob"),
    lambda v: v.add_entry("bob", Entry(title="New", username="", password="x")),
    lambda v: v.get_entry("", "Mine"),
])
def test_non_owner_denied_on_every_operation(op):
    v = _shared_vault()
    with pytest.raises(AccessDeniedError):
        op(v)
    assert [e.title for e in v.entries] == ["Mine", "Bobs"]  # nothing changed


@pytest.mark.parametrize("op", [
    lambda v: v.get_entry("alice", "Bobs"),
    lambda v: v.delete_entry("alice", "Bobs"),
    lambda v: v.update_entry("alice", "Bobs", password="stolen"),
])
def test_foreign_entry_denied_even_in_own_vault(op):
    v = _shared_vault()
    with pytest.raises(AccessDeniedError):
        op(v)
    assert v.entries[1].password == "pw-b"


def test_list_only_shows_own_entries():
    assert _shared_vault().list_titles("alice") == ["Mine"]


def test_add_sets_owner_to_acting_user():
    v = Vault(owner="alice")
    e = Entry(title="X", username="", password="p", owner="mallory")
    v.add_entry("alice", e)
    assert e.owner == "alice"


def test_other_user_cannot_unlock(new_vault, prompts):
    with pytest.raises(AccessDeniedError):
        sessionmod.unlock(new_vault, "bob")
    assert prompts == []  # refused before any password was asked for


def test_owner_field_tampering_detected(new_vault, prompts):
    with open(new_vault) as f:
        env = json.load(f)
    env["owner"] = "bob"  # owner is bound into the GCM AAD
    with open(new_vault, "w") as f:
        json.dump(env, f)
    prompts.extend([MASTER] * 3)
    with pytest.raises(sessionmod.AuthenticationError):
        sessionmod.unlock(new_vault, "bob")


def test_owner_in_aad():
    key = os.urandom(32)
    env = Vault(owner="alice").seal(key, fast_params())
    env["owner"] = "bob"
    with pytest.raises(DecryptionError):
        Vault.unseal(key, env)


def test_session_operations_use_session_user(new_vault, prompts):
    prompts.append(MASTER)
    sess = sessionmod.unlock(new_vault, USER)
    sess.add(Entry(title="T", username="", password="p"))
    sess.vault.entries.append(Entry(title="Other", username="", password="q", owner="bob"))
    with pytest.raises(AccessDeniedError):
        sess.get("Other")
    with pytest.raises(AccessDeniedError):
        sess.delete("Other")
    assert sess.list_titles() == ["T"]
    sess.lock()
    with pytest.raises(VaultError):
        sess.list_titles()  # locked session refuses all record operations


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership / symlinks")
@pytest.mark.parametrize("kind", ["symlink", "other_uid"])
def test_unsafe_vault_file_denied_and_logged(new_vault, prompts, monkeypatch, capsys, kind):
    target = new_vault
    if kind == "symlink":
        target = new_vault + ".link.json"
        os.symlink(new_vault, target)
    else:
        other_uid = os.getuid() + 1
        monkeypatch.setattr(os, "getuid", lambda: other_uid)
    assert cli.main(["--user", USER, "--vault", target, "list"]) == 1
    assert prompts == []  # refused before any password was asked for
    assert "regular file owned by you" in capsys.readouterr().err
    with open(audit.log_path_for(target)) as f:
        events = [json.loads(line) for line in f]
    assert any(e["event"] == "access_denied" and e.get("reason") == "vault_file" for e in events)
