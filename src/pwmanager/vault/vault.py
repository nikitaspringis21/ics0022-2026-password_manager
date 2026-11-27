"""Vault: the domain/business-logic layer.

Holds the decrypted list of Entry objects for an unlocked session and
knows how to seal itself into an on-disk envelope (via the crypto
module) and unseal an envelope back into entries. It never touches the
filesystem directly — that's the Storage layer's job.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

from pwmanager.crypto import cipher, kdf
from pwmanager.models import Entry, _now_iso
from pwmanager.validation import ValidationError, clean_title, clean_user

VAULT_FORMAT_VERSION = 2  # v2: owner bound into the authenticated header


class VaultError(Exception):
    """User-facing vault error. Messages must never contain secrets."""


class AccessDeniedError(VaultError):
    """The acting user is not allowed to touch this vault or record."""


@dataclass
class Vault:
    owner: str = ""
    entries: list[Entry] = field(default_factory=list)

    # -- access control ----------------------------------------------------
    # Every record operation takes the acting `user` and goes through
    # _authorize / _owned_by, so there is no code path that reads or
    # changes an entry without an ownership check.

    def _authorize(self, user: str) -> None:
        if not user or user != self.owner:
            raise AccessDeniedError("Access denied: this vault belongs to another user.")

    def _owned_by(self, user: str) -> list[Entry]:
        self._authorize(user)
        return [e for e in self.entries if e.owner == user]

    def _find(self, user: str, title: str) -> Optional[Entry]:
        self._authorize(user)
        try:
            title = clean_title(title)  # same normalisation as stored titles
        except ValidationError as exc:
            raise VaultError(f"Invalid entry: {exc}") from None
        entry = next((e for e in self.entries if e.title == title), None)
        if entry is not None and entry.owner != user:
            raise AccessDeniedError("Access denied: entry belongs to another user.")
        return entry

    # -- entry operations -------------------------------------------------

    def add_entry(self, user: str, entry: Entry) -> None:
        self._authorize(user)
        entry.owner = user
        try:
            entry.validate()
        except ValidationError as exc:
            raise VaultError(f"Invalid entry: {exc}") from None
        if any(e.title == entry.title for e in self.entries):
            raise VaultError("An entry with that title already exists.")
        self.entries.append(entry)

    def get_entry(self, user: str, title: str) -> Optional[Entry]:
        return self._find(user, title)

    def update_entry(self, user: str, title: str, /, **changes: str) -> Entry:
        """Apply `changes` (title/username/password/url/notes) to an
        entry. All fields are re-validated; on failure nothing changes."""
        entry = self._find(user, title)
        if entry is None:
            raise VaultError("No such entry.")
        allowed = {"title", "username", "password", "url", "notes"}
        if not set(changes) <= allowed:
            raise VaultError("Unknown field.")
        new_title = changes.get("title", entry.title)
        if new_title != entry.title and any(e.title == new_title for e in self.entries):
            raise VaultError("An entry with that title already exists.")
        candidate = Entry(**{**entry.to_dict(), **changes, "updated_at": _now_iso()})
        try:
            candidate.validate()
        except ValidationError as exc:
            raise VaultError(f"Invalid entry: {exc}") from None
        self.entries[self.entries.index(entry)] = candidate
        return candidate

    def delete_entry(self, user: str, title: str) -> bool:
        entry = self._find(user, title)
        if entry is None:
            return False
        self.entries.remove(entry)
        return True

    def list_titles(self, user: str) -> list[str]:
        return [e.title for e in self._owned_by(user)]

    # -- (de)serialisation to the plaintext-JSON layer ---------------------

    def to_bytes(self) -> bytes:
        payload = {"entries": [e.to_dict() for e in self.entries]}
        return json.dumps(payload).encode("utf-8")

    @classmethod
    def from_bytes(cls, data: bytes, owner: str) -> "Vault":
        try:
            payload = json.loads(data.decode("utf-8"))
            return cls(owner=owner, entries=[Entry.from_dict(d) for d in payload["entries"]])
        except (ValueError, KeyError, TypeError) as exc:
            # Only reachable if the plaintext authenticated but has an
            # unexpected shape (e.g. written by an incompatible version).
            raise VaultError("Vault contents are not in the expected format.") from exc

    # -- seal / unseal (crypto boundary) -----------------------------------

    def seal(self, key: bytes, kdf_params: kdf.KdfParams) -> dict:
        """Encrypt this vault into the on-disk envelope format."""
        header = {
            "version": VAULT_FORMAT_VERSION,
            "owner": self.owner,
            "kdf": kdf_params.to_dict(),
        }
        aad = json.dumps(header, sort_keys=True).encode("utf-8")
        blob = cipher.seal(key, self.to_bytes(), aad)
        return {
            **header,
            "cipher": {
                "algorithm": "AES-256-GCM",
                "nonce": _b64(blob.nonce),
            },
            "ciphertext": _b64(blob.ciphertext),
        }

    @classmethod
    def unseal(cls, key: bytes, envelope: dict) -> "Vault":
        """Decrypt an on-disk envelope back into a Vault."""
        header, blob = parse_envelope(envelope)
        aad = json.dumps(header, sort_keys=True).encode("utf-8")
        plaintext = cipher.unseal(key, blob, aad)  # DecryptionError on wrong key / tampering
        return cls.from_bytes(plaintext, header["owner"])


def parse_envelope(envelope: dict) -> tuple[dict, cipher.SealedBlob]:
    """Structurally validate an on-disk envelope *before* any crypto runs.

    Returns the header (used as AAD) and the sealed blob. Raises
    VaultError with a generic message on any malformed input, so a
    corrupted or hand-edited file never produces a raw traceback.
    """
    if not isinstance(envelope, dict):
        raise VaultError("Vault file is not a valid vault (unexpected structure).")
    if envelope.get("version") != VAULT_FORMAT_VERSION:
        raise VaultError("Unsupported or missing vault format version.")
    try:
        header = {"version": envelope["version"], "owner": clean_user(envelope["owner"]),
                  "kdf": envelope["kdf"]}
        if envelope["cipher"]["algorithm"] != "AES-256-GCM":
            raise VaultError("Unsupported cipher in vault file.")
        nonce = _b64d(envelope["cipher"]["nonce"])
        ciphertext = _b64d(envelope["ciphertext"])
    except (KeyError, TypeError, ValueError) as exc:
        raise VaultError("Vault file is corrupted (missing or malformed fields).") from exc
    if len(nonce) != cipher.NONCE_LEN or len(ciphertext) < 16:  # 16 = GCM tag
        raise VaultError("Vault file is corrupted (bad nonce or ciphertext length).")
    return header, cipher.SealedBlob(nonce=nonce, ciphertext=ciphertext)


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    import base64

    return base64.b64decode(data, validate=True)