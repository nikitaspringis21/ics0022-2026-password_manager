"""Domain model for a single vault entry.

This module has no crypto and no file I/O in it on purpose — it is just
the shape of the data that the Vault module encrypts as a whole.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone

from pwmanager import validation


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Entry:
    """A single credential stored in the vault, owned by one user."""

    title: str
    username: str
    password: str
    url: str = ""
    notes: str = ""
    owner: str = ""
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)

    def validate(self) -> None:
        """Validate and normalise every field in place. Raises
        ValidationError (field name only, never the value)."""
        self.title = validation.clean_title(self.title)
        self.username = validation.clean_username(self.username)
        self.password = validation.clean_password(self.password)
        self.url = validation.clean_url(self.url)
        self.notes = validation.clean_notes(self.notes)
        if self.owner:
            self.owner = validation.clean_user(self.owner)
        for name in ("id", "created_at", "updated_at"):
            if not isinstance(getattr(self, name), str):
                raise validation.ValidationError(f"{name} must be text.")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Entry":
        if not isinstance(data, dict):
            raise validation.ValidationError("entry must be an object.")
        # Ignore unknown keys so a newer vault version doesn't crash this one.
        known = {f for f in cls.__dataclass_fields__}
        entry = cls(**{k: v for k, v in data.items() if k in known})
        entry.validate()  # data from disk is untrusted too
        return entry
