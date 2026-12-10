"""Сборка реального приложения: одна база, AuthService и AccessService."""
from pathlib import Path
from app.crypto_fields import load_data_key
from app.auth import AuthService
from app.authorization import AccessService
from app.migrations import import_legacy
from app.storage.files import FileStore


def open_application(root: Path):
    data_key = load_data_key()
    root = Path(root)
    database = root / "data" / "application.sqlite3"
    import_legacy(root / "data" / "users.sqlite3",
                  root / "data" / "requests.sqlite3", database)
    auth = AuthService(database)
    access = AccessService(database, auth.resolve,
                           FileStore(root / "private_data" / "attachments"), data_key=data_key)
    return auth, access
