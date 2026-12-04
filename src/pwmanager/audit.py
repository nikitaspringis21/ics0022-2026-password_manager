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
  `vault.json` -> `vault.log`. It is opened with O_NOFOLLOW (where the
  OS has it), so a planted `vault.log` symlink cannot redirect writes.
- Every record carries a random per-invocation `session_id`, so the
  events of one CLI run can be correlated without identifying anything.
"""
from __future__ import annotations

import json
import logging
import os
import stat
import uuid
from datetime import datetime, timezone

LOGGER_NAME = "pwmanager.audit"
ALLOWED_FIELDS = ("event", "session_id", "user", "entry_id", "outcome", "reason", "attempt",
                  "error_type")

_logger = logging.getLogger(LOGGER_NAME)
_logger.setLevel(logging.INFO)
_logger.propagate = False  # never leak into a root handler / stderr
_logger.addHandler(logging.NullHandler())  # no "lastResort" printing to stderr
_session_id: str | None = None


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {"ts": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                "level": record.levelname}
        fields = getattr(record, "fields", {})
        data.update({k: fields[k] for k in ALLOWED_FIELDS if k in fields})
        return json.dumps(data, ensure_ascii=True)


def log_path_for(vault_path: str) -> str:
    return os.path.splitext(vault_path)[0] + ".log"


class _FdHandler(logging.StreamHandler):
    """Writes to the already-opened log fd and closes it on close().
    (logging.FileHandler would reopen the file by path, which follows
    symlinks.)"""

    def close(self) -> None:
        try:
            self.flush()
            self.stream.close()
        finally:
            super().close()


def configure(vault_path: str) -> None:
    """Send audit events to the log file belonging to `vault_path`.
    Raises OSError if the log can't be opened (e.g. it is a symlink);
    the CLI then warns and carries on without logging."""
    global _session_id
    close()
    _session_id = uuid.uuid4().hex
    path = log_path_for(vault_path)
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        return  # nothing to log next to; commands will fail cleanly on their own
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, stat.S_IRUSR | stat.S_IWUSR)
    handler = _FdHandler(os.fdopen(fd, "a", encoding="utf-8"))
    handler.setFormatter(JsonFormatter())
    _logger.addHandler(handler)


def close() -> None:
    for h in [h for h in _logger.handlers if isinstance(h, _FdHandler)]:
        _logger.removeHandler(h)
        h.close()


def event(name: str, level: int = logging.INFO, **fields: object) -> None:
    fields["event"] = name
    fields["session_id"] = _session_id
    _logger.log(level, name, extra={"fields": fields})
