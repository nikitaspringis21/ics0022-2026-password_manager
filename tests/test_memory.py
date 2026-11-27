"""Memory-handling checks: secrets live in bytearrays that are wiped
after use, on success *and* failure paths."""
import os
import sys

import pytest

from pwmanager.crypto import memutil
from pwmanager.models import Entry
from pwmanager.vault import session as sessionmod
from tests.conftest import MASTER, USER


@pytest.fixture
def wiped(monkeypatch):
    """Record every buffer passed to zero() so we can check it is all-zero."""
    seen = []
    real = memutil.zero

    def spy(buf):
        real(buf)
        seen.append(buf)
    monkeypatch.setattr(sessionmod, "zero", spy)
    return seen


def _all_zero(buf):
    return buf == bytearray(len(buf))


def test_master_password_and_key_wiped_after_init(vault_path, prompts, wiped):
    prompts.extend([MASTER, MASTER])
    sessionmod.create_vault(vault_path, USER)
    lens = sorted(len(b) for b in wiped)
    assert lens == sorted([len(MASTER.encode()), 32])
    assert all(_all_zero(b) for b in wiped)


def test_buffers_wiped_after_failed_unlock(new_vault, prompts, wiped):
    prompts.extend(["bad-1", "bad-2", "bad-3"])
    with pytest.raises(sessionmod.AuthenticationError):
        sessionmod.unlock(new_vault, USER)
    assert len(wiped) == 6  # 3 x (password, key)
    assert all(_all_zero(b) for b in wiped)


def test_password_buffer_wiped_after_successful_unlock(new_vault, prompts, wiped):
    prompts.append(MASTER)
    sess = sessionmod.unlock(new_vault, USER)
    assert [len(b) for b in wiped] == [len(MASTER.encode())] and _all_zero(wiped[0])
    assert not _all_zero(sess._key)  # key is live while unlocked...
    sess.lock()
    assert _all_zero(sess._key)      # ...and wiped on lock


def test_lock_clears_decrypted_entries(new_vault, prompts):
    prompts.append(MASTER)
    sess = sessionmod.unlock(new_vault, USER)
    sess.add(Entry(title="T", username="", password="p"))
    sess.lock()
    assert sess.vault.entries == []


def test_change_master_wipes_old_key(new_vault, prompts):
    prompts.append(MASTER)
    sess = sessionmod.unlock(new_vault, USER)
    old_key = sess._key
    new_master = "a different long passphrase"
    prompts.extend([new_master, new_master])
    sess.change_master_password(new_vault)
    assert _all_zero(old_key) and sess._key is not old_key
    sess.lock()
    prompts.append(new_master)
    sessionmod.unlock(new_vault, USER).lock()


def test_zero_only_affects_original_buffer():
    secret = bytearray(b"top-secret")
    copy = bytearray(secret)
    memutil.zero(copy)
    assert secret == bytearray(b"top-secret") and _all_zero(copy)


@pytest.mark.skipif(os.name != "posix", reason="POSIX rlimits")
def test_core_dumps_disabled():
    import resource
    assert memutil.disable_core_dumps() is True
    assert resource.getrlimit(resource.RLIMIT_CORE)[0] == 0


def test_mlock_is_best_effort():
    buf = bytearray(b"k" * 32)
    assert memutil.mlock(buf) in (True, False)  # never raises
    memutil.munlock(buf)
    memutil.zero(buf)  # buffer still usable/wipable after (un)locking
    assert _all_zero(buf)
    assert memutil.mlock(bytearray()) is False
