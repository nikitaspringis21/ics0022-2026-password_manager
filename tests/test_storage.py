import os
import stat

import pytest

from pwmanager.storage.file_storage import (StorageError, UnsafeVaultFileError,
                                            check_vault_file, load_envelope,
                                            permissions_too_open, save_envelope)


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_saved_file_is_owner_only(tmp_path):
    p = tmp_path / "v.json"
    save_envelope(str(p), {"a": 1})
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert not permissions_too_open(str(p))
    os.chmod(p, 0o644)
    assert permissions_too_open(str(p))


def test_atomic_write_leaves_no_temp_files(tmp_path):
    p = tmp_path / "v.json"
    save_envelope(str(p), {"a": 1})
    save_envelope(str(p), {"a": 2})
    assert load_envelope(str(p)) == {"a": 2}
    assert [f.name for f in tmp_path.iterdir()] == ["v.json"]


def test_missing_file(tmp_path):
    with pytest.raises(StorageError, match="No vault found"):
        load_envelope(str(tmp_path / "nope.json"))


def test_not_json(tmp_path):
    p = tmp_path / "v.json"
    p.write_text("garbage")
    with pytest.raises(StorageError, match="corrupted"):
        load_envelope(str(p))

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX ownership / symlinks")


@posix_only
def test_symlinked_vault_is_refused(tmp_path):
    real = tmp_path / "real.json"
    save_envelope(str(real), {"a": 1})
    link = tmp_path / "v.json"
    os.symlink(real, link)
    with pytest.raises(UnsafeVaultFileError, match="regular file owned by you"):
        load_envelope(str(link))


@posix_only
def test_vault_owned_by_other_uid_is_refused(tmp_path, monkeypatch):
    p = tmp_path / "v.json"
    save_envelope(str(p), {"a": 1})
    other_uid = os.getuid() + 1
    monkeypatch.setattr(os, "getuid", lambda: other_uid)
    with pytest.raises(UnsafeVaultFileError):
        load_envelope(str(p))
    assert issubclass(UnsafeVaultFileError, StorageError)


def test_ownership_check_skipped_off_posix(tmp_path, monkeypatch):
    p = tmp_path / "v.json"
    save_envelope(str(p), {"a": 1})
    monkeypatch.setattr(os, "name", "nt")
    check_vault_file(str(p))  # no error
