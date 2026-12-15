"""Сборка реального приложения: одна база, AuthService и AccessService."""
import atexit
from functools import lru_cache
from pathlib import Path
from app.audit_log import AuditLog
from app.crypto_fields import load_data_key
from app.auth import AuthService
from app.authorization import AccessService
from app.migrations import import_legacy
from app.storage.files import FileStore


@lru_cache(maxsize=1)
def process_audit():
    audit = AuditLog.configured()
    atexit.register(audit.close)
    return audit


def open_application(root: Path, *, audit=None):
    data_key = load_data_key()
    if audit is None:
        audit = process_audit()
    root = Path(root)
    database = root / "data" / "application.sqlite3"
    import_legacy(root / "data" / "users.sqlite3",
                  root / "data" / "requests.sqlite3", database)
    auth = AuthService(database, audit=audit)
    access = AccessService(database, auth.resolve,
                           FileStore(root / "private_data" / "attachments"), data_key=data_key, audit=audit)
    return auth, access
