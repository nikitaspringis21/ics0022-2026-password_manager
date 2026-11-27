"""Input validation and sanitisation for every user-supplied field.

All checks are allow-list style (type, length, character class) and run
at the trust boundary: on CLI input *and* on entries loaded from a vault
file, so a hand-crafted vault can't smuggle in malformed data either.
Error messages name the field but never echo its value (it may be a
secret).
"""
from __future__ import annotations

import re
import unicodedata
from urllib.parse import urlsplit


class ValidationError(ValueError):
    """A field failed validation. The message never contains the value."""


USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")  # vault owner / OS-style user name

MAX_LEN = {
    "title": 100,
    "username": 256,
    "password": 1024,
    "url": 2048,
    "notes": 4096,
}
MAX_MASTER_PASSWORD_LEN = 1024
ALLOWED_URL_SCHEMES = ("http", "https")


def _has_control_chars(value: str, allow_newlines: bool = False) -> bool:
    allowed = {"\n", "\t"} if allow_newlines else set()
    return any(unicodedata.category(ch)[0] == "C" and ch not in allowed for ch in value)


def _check_str(name: str, value: object, *, required: bool, allow_newlines: bool = False) -> str:
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be text.")
    value = unicodedata.normalize("NFC", value)
    if required and not value.strip():
        raise ValidationError(f"{name} must not be empty.")
    if len(value) > MAX_LEN[name]:
        raise ValidationError(f"{name} must be at most {MAX_LEN[name]} characters.")
    if _has_control_chars(value, allow_newlines):
        raise ValidationError(f"{name} contains control characters.")
    return value


def clean_title(value: object) -> str:
    return _check_str("title", value, required=True).strip()


def clean_username(value: object) -> str:
    return _check_str("username", value, required=False).strip()


def clean_password(value: object) -> str:
    # Not stripped: leading/trailing spaces may be part of a real password.
    if isinstance(value, str) and "\x00" in value:
        raise ValidationError("password contains a NUL character.")
    if not isinstance(value, str) or not value:
        raise ValidationError("password must not be empty.")
    if len(value) > MAX_LEN["password"]:
        raise ValidationError(f"password must be at most {MAX_LEN['password']} characters.")
    return value


def clean_url(value: object) -> str:
    value = _check_str("url", value, required=False).strip()
    if not value:
        return ""
    if any(ch.isspace() for ch in value):
        raise ValidationError("url must not contain whitespace.")
    parts = urlsplit(value)
    if parts.scheme.lower() not in ALLOWED_URL_SCHEMES or not parts.netloc:
        raise ValidationError("url must be an http:// or https:// address.")
    return value


def clean_notes(value: object) -> str:
    return _check_str("notes", value, required=False, allow_newlines=True)


def clean_user(value: object) -> str:
    """Vault owner name (`--user`)."""
    if not isinstance(value, str) or not USERNAME_RE.fullmatch(value):
        raise ValidationError("user name must be 1-32 characters of A-Z a-z 0-9 . _ -")
    return value


def check_master_password_length(pw: str) -> None:
    if len(pw) > MAX_MASTER_PASSWORD_LEN:
        raise ValidationError(f"master password must be at most {MAX_MASTER_PASSWORD_LEN} characters.")
    if "\x00" in pw:
        raise ValidationError("master password contains a NUL character.")
