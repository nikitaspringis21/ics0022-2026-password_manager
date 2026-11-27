"""Structured (JSON Lines) audit log of security-relevant events.

One JSON object per line, e.g.
  {"ts": "...", "level": "INFO", "event": "entry_added", "user": "alice",
   "entry_id": "6f1c...", "outcome": "success"}

Rules (threat-model.md, I3):
- Only allow-listed fields are ever written; anything else passed to
  `event()` is dropped, so a secret can't end up in the log by accident.
- Entries are identified by their random UUID, never by title, username,
  URL or password.
- The log file is created owner-only (0600), next to the vault:
  `vault.json` -> `vault.log`.
"""
from __future__ import annotations

import json
import logging
import os
import stat
from datetime import datetime, timezone

LOGGER_NAME = "pwmanager.audit"
ALLOWED_FIELDS = ("event", "user", "entry_id", "outcome", "reason", "attempt", "error_type")

_logger = logging.getLogger(LOGGER_NAME)
_logger.setLevel(logging.INFO)
_logger.propagate = False  # never leak into a root handler / stderr
_logger.addHandler(logging.NullHandler())  # no "lastResort" printing to stderr


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                "level": record.levelname}
        fields = getattr(record, "fields", {})
        data.update({k: fields[k] for k in ALLOWED_FIELDS if k in fields})
        return json.dumps(data, ensure_ascii=True)


def log_path_for(vault_path: str) -> str:
    return os.path.splitext(vault_path)[0] + ".log"


def configure(vault_path: str) -> None:
    """Send audit events to the log file belonging to `vault_path`."""
    close()
    path = log_path_for(vault_path)
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        return  # nothing to log next to; commands will fail cleanly on their own
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, stat.S_IRUSR | stat.S_IWUSR)
    os.close(fd)
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(JsonFormatter())
    _logger.addHandler(handler)


def close() -> None:
    for h in [h for h in _logger.handlers if isinstance(h, logging.FileHandler)]:
        _logger.removeHandler(h)
        h.close()


def event(name: str, level: int = logging.INFO, **fields: object) -> None:
    fields["event"] = name
    _logger.log(level, name, extra={"fields": fields})
