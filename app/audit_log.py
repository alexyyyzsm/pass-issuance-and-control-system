"""Однопроцессный журнал событий безопасности."""
import json
import logging
import os
import re
from contextlib import AbstractContextManager
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import RLock
from uuid import uuid4

EVENTS = {
    "AUTH_OK": (logging.INFO, "success"),
    "AUTH_REJECT": (logging.WARNING, "denied"),
    "READ_OK": (logging.INFO, "success"),
    "ACCESS_REJECT": (logging.WARNING, "denied"),
    "DATA_INTEGRITY_ERROR": (logging.ERROR, "failure"),
    "INTERNAL_ERROR": (logging.ERROR, "failure"),
}
REASONS = {"BAD_CREDENTIALS", "POLICY_DENIED", "INVALID_DATA"}


class AuditUnavailable(RuntimeError):
    """Фиксированная диагностика без путей и данных исключения."""


class CheckedFileHandler(RotatingFileHandler):
    def handleError(self, record):
        raise AuditUnavailable("AUDIT_WRITE_FAILED") from None

    def emit(self, record):
        if self._closed:
            raise AuditUnavailable("AUDIT_WRITE_FAILED")
        super().emit(record)


def safe_id(value):
    if value is None:
        return None
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", value):
        return value
    return "[invalid]"


def allowed_details(details):
    result = {}
    if isinstance(details, dict):
        if "reason_code" in details:
            reason = details["reason_code"]
            valid = isinstance(reason, str) and reason in REASONS
            result["reason_code"] = reason if valid else "UNSPECIFIED"
        if "email" in details:
            result["email"] = "[masked]"
    return result


def configured_directory():
    override = os.getenv("PR10_AUDIT_DIR")
    if override:
        path = Path(override)
        if not path.is_absolute():
            raise AuditUnavailable("AUDIT_OPEN_FAILED")
        return path
    base = Path(os.getenv("LOCALAPPDATA") or Path.home() / ".local" / "state")
    return base / "ProtectedSoftwareLab" / "pass-issuance-and-control-system" / "pr10"


class AuditLog(AbstractContextManager):
    def __init__(self, path, min_level=logging.INFO):
        self._lock = RLock()
        self._closed = False
        self.logger = logging.Logger("pr10.audit", level=min_level)
        self.logger.propagate = False
        try:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self.handler = CheckedFileHandler(
                path, maxBytes=65536, backupCount=3, encoding="utf-8"
            )
        except (OSError, ValueError):
            raise AuditUnavailable("AUDIT_OPEN_FAILED") from None
        self.handler.setFormatter(logging.Formatter("%(message)s"))
        self.logger.addHandler(self.handler)

    @classmethod
    def configured(cls):
        return cls(configured_directory() / "security.jsonl")

    def emit(self, event_code, request_id, *, actor_id=None, resource_id=None, details=None):
        level, outcome = EVENTS[event_code]
        if not isinstance(request_id, str) or not re.fullmatch("[0-9a-f]{32}", request_id):
            raise ValueError("INVALID_REQUEST_ID")
        event = {
            "schema_version": 1,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_id": uuid4().hex,
            "request_id": request_id,
            "event_code": event_code,
            "level": logging.getLevelName(level),
            "outcome": outcome,
            "actor_id": safe_id(actor_id),
            "resource_id": safe_id(resource_id),
            "details": allowed_details(details),
        }
        message = json.dumps(event, ensure_ascii=True, separators=(",", ":"))
        with self._lock:
            if self._closed or self.handler._closed:
                raise AuditUnavailable("AUDIT_WRITE_FAILED")
            if level >= self.logger.level and not self.logger.isEnabledFor(level):
                raise AuditUnavailable("AUDIT_WRITE_FAILED")
            self.logger.log(level, message)

    def close(self):
        with self._lock:
            if not self._closed:
                self._closed = True
                self.logger.removeHandler(self.handler)
                try:
                    self.handler.close()
                except (OSError, ValueError):
                    raise AuditUnavailable("AUDIT_WRITE_FAILED") from None

    def __exit__(self, *args):
        self.close()
