"""User-management module: master password handling and session state.

This is the layer the CLI talks to instead of touching crypto/storage
directly. Authentication works by *trial decryption*: the master
password is run through Argon2id and the resulting key is used to open
the vault. AES-GCM's authentication tag only verifies with the correct
key, so the vault unlocks if and only if the password is correct. No
password hash is stored anywhere (design-decisions.md, section 1).
"""
from __future__ import annotations

import getpass
import logging
import sys
from dataclasses import dataclass
from typing import Optional

from zxcvbn import zxcvbn

from pwmanager import audit
from pwmanager.crypto import kdf
from pwmanager.crypto.cipher import DecryptionError
from pwmanager.crypto.memutil import mlock, munlock, zero
from pwmanager.models import Entry
from pwmanager.storage.file_storage import (UnsafeVaultFileError, load_envelope, save_envelope,
                                            vault_exists)
from pwmanager.validation import ValidationError, check_master_password_length, clean_user
from pwmanager.vault.vault import AccessDeniedError, Vault, VaultError

MIN_MASTER_PASSWORD_LEN = 12
MIN_ZXCVBN_SCORE = 3  # 0-4; 3 = "safely unguessable" (~10^10 guesses)
ZXCVBN_MAX_LEN = 72   # zxcvbn refuses longer input
MAX_UNLOCK_ATTEMPTS = 3


class AuthenticationError(VaultError):
    """Raised when the master password could not be verified."""


@dataclass
class Session:
    """An unlocked session: holds the acting user, the derived key and
    the decrypted Vault for the lifetime of one CLI invocation, then is
    discarded. The CLI performs record operations only through the
    methods below, which pass `self.user` to the Vault's access checks
    and write an audit event for each operation."""

    user: str
    vault: Vault
    _key: bytearray
    _kdf_params: kdf.KdfParams
    _locked: bool = False

    def _check_open(self) -> None:
        if self._locked:
            raise VaultError("Session is locked.")

    def _guarded(self, op: str, fn, /, *args, **kwargs):
        self._check_open()
        try:
            return fn(self.user, *args, **kwargs)
        except AccessDeniedError:
            audit.event("access_denied", logging.WARNING, user=self.user, reason=op)
            raise

    # -- record operations (all access-controlled + audited) ---------------

    def add(self, entry: Entry) -> None:
        self._guarded("add", self.vault.add_entry, entry)
        audit.event("entry_added", user=self.user, entry_id=entry.id, outcome="success")

    def get(self, title: str, purpose: str = "read") -> Optional[Entry]:
        entry = self._guarded(purpose, self.vault.get_entry, title)
        if entry is not None and purpose != "exists":  # existence checks aren't reads
            audit.event(f"entry_{purpose}", user=self.user, entry_id=entry.id, outcome="success")
        return entry

    def update(self, title: str, /, **changes: str) -> Entry:
        entry = self._guarded("update", self.vault.update_entry, title, **changes)
        audit.event("entry_updated", user=self.user, entry_id=entry.id, outcome="success",
                    reason=",".join(sorted(changes)))  # field names only, never values
        return entry

    def delete(self, title: str) -> bool:
        entry = self._guarded("delete", self.vault.get_entry, title)
        if entry is None:
            return False
        self._guarded("delete", self.vault.delete_entry, title)
        audit.event("entry_deleted", user=self.user, entry_id=entry.id, outcome="success")
        return True

    def list_titles(self) -> list[str]:
        titles = self._guarded("list", self.vault.list_titles)
        audit.event("entries_listed", user=self.user, outcome="success")
        return titles

    # -- vault-level operations ---------------------------------------------

    def save(self, path: str) -> None:
        self._check_open()
        envelope = self.vault.seal(bytes(self._key), self._kdf_params)
        save_envelope(path, envelope)

    def change_master_password(self, path: str) -> None:
        """Re-encrypt the vault under a new master password, with a fresh
        salt (so the new key is unrelated to the old one)."""
        self._check_open()
        password = prompt_master_password(confirm=True, label="New master password: ")
        new_key = bytearray()
        try:
            params = kdf.KdfParams.generate()
            new_key = bytearray(kdf.derive_key(bytes(password), params))
            save_envelope(path, self.vault.seal(bytes(new_key), params))
        except BaseException:
            zero(new_key)
            raise
        finally:
            zero(password)
        munlock(self._key)
        zero(self._key)
        self._key, self._kdf_params = new_key, params
        mlock(self._key)
        audit.event("master_password_changed", user=self.user, outcome="success")

    def lock(self) -> None:
        """Drop the key material and the decrypted entries. Call this in
        a `finally` block so it runs even if a command raises."""
        zero(self._key)
        munlock(self._key)
        self.vault.entries.clear()
        self._locked = True

    @property
    def locked(self) -> bool:
        return self._locked


def prompt_secret(prompt: str) -> str:
    """Single choke point for all secret input: non-echoing, interactive
    only. Never accept secrets via argv/env (threat-model.md, M3/M4/I4)."""
    return getpass.getpass(prompt)


def check_master_password_strength(pw: str) -> None:
    """Policy for M2: minimum length, not too repetitive, and a zxcvbn
    score of at least MIN_ZXCVBN_SCORE. Only the first ZXCVBN_MAX_LEN
    characters are scored (a lower bound on the real strength). Error
    messages show zxcvbn's generic warning, never the password."""
    if len(pw) < MIN_MASTER_PASSWORD_LEN:
        raise VaultError(
            f"Master password must be at least {MIN_MASTER_PASSWORD_LEN} characters "
            "(a passphrase of several random words works well)."
        )
    if len(set(pw)) < 4:
        raise VaultError("Master password is too repetitive.")
    result = zxcvbn(pw[:ZXCVBN_MAX_LEN])
    if result["score"] < MIN_ZXCVBN_SCORE:
        warning = result["feedback"]["warning"] or "It would be easy to guess."
        raise VaultError(f"Master password is too weak: {warning} "
                         "Try a passphrase of several random words.")


def prompt_master_password(confirm: bool = False, label: str = "Master password: ") -> bytearray:
    """Interactive, non-echoing password prompt. Returns a bytearray so
    the caller can zero it after use. (The `str` returned by getpass is
    immutable and cannot be wiped -- see threat-model.md, V1.)"""
    pw = prompt_secret(label)
    try:
        check_master_password_length(pw)
    except ValidationError as exc:
        raise VaultError(str(exc)) from None
    if confirm:
        check_master_password_strength(pw)
        if prompt_secret("Confirm master password: ") != pw:
            raise VaultError("Passwords did not match.")
    return bytearray(pw.encode("utf-8"))


def _check_user(user: str) -> str:
    try:
        return clean_user(user)
    except ValidationError as exc:
        raise VaultError(str(exc)) from None


def create_vault(path: str, user: str) -> None:
    """`pwmanager init` -- create a brand-new, empty vault owned by `user`."""
    user = _check_user(user)
    if vault_exists(path):
        raise VaultError(f"A vault already exists at {path!r}; refusing to overwrite it.")
    password = prompt_master_password(confirm=True)
    key = bytearray()
    try:
        params = kdf.KdfParams.generate()
        key = bytearray(kdf.derive_key(bytes(password), params))
        save_envelope(path, Vault(owner=user).seal(bytes(key), params))
    finally:
        zero(password)
        zero(key)
    audit.event("vault_created", user=user, outcome="success")


def unlock(path: str, user: str, attempts: int = MAX_UNLOCK_ATTEMPTS) -> Session:
    """Prompt for the master password and decrypt the vault into a live
    Session for `user`. The vault is only returned after the GCM tag
    verifies; on failure the user may retry up to `attempts` times (each
    try costs a full Argon2id derivation, which is the real brute-force
    throttle). A user who doesn't own the vault is refused before any
    password is asked for; the owner field is also bound into the GCM
    AAD, so editing it on disk makes decryption fail. On POSIX a vault
    file that is a symlink or owned by another OS user is refused too."""
    user = _check_user(user)
    try:
        envelope = load_envelope(path)  # StorageError if missing / unsafe / not JSON
    except UnsafeVaultFileError:
        audit.event("access_denied", logging.WARNING, user=user, reason="vault_file")
        raise
    try:
        params = kdf.KdfParams.from_dict(envelope.get("kdf") if isinstance(envelope, dict) else None)
    except kdf.KdfParamsError as exc:
        raise VaultError(f"Vault file is corrupted or unsupported: {exc}") from exc
    if envelope.get("owner") != user:
        audit.event("access_denied", logging.WARNING, user=user, reason="unlock")
        raise AccessDeniedError("Access denied: this vault belongs to another user.")

    for attempt in range(1, attempts + 1):
        password = prompt_master_password(confirm=False)
        key = bytearray()
        try:
            key = bytearray(kdf.derive_key(bytes(password), params))
            vault = Vault.unseal(bytes(key), envelope)
        except DecryptionError:
            zero(key)
            audit.event("unlock_failed", logging.WARNING, user=user, attempt=attempt,
                        outcome="failure")
            if attempt < attempts:
                print("Wrong master password, try again.", file=sys.stderr)
                continue
            raise AuthenticationError(
                "Could not unlock vault: wrong master password, or the vault "
                "file is corrupted/tampered with."
            ) from None
        except BaseException:
            zero(key)
            raise
        finally:
            zero(password)
        mlock(key)
        audit.event("unlock_success", user=user, attempt=attempt, outcome="success")
        return Session(user=user, vault=vault, _key=key, _kdf_params=params)
    raise AuthenticationError("Could not unlock vault.")  # attempts == 0
