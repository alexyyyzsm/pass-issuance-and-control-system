"""Аддитивная схема v0.8 и доверенный перенос раздельных баз v0.7.

Перенос выполняется локально при остановленных старых версиях приложения.
Исходные файлы не изменяются; повторный запуск не импортирует их заново.
"""
from contextlib import closing, ExitStack
from pathlib import Path
import sqlite3

from app.auth import AuthService
from app.repositories.requests import RequestRepository


def initialize_authorization(database: Path) -> None:
    AuthService(database).initialize()
    RequestRepository(database).initialize()
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("BEGIN IMMEDIATE")
        # SQL-идентификаторы ниже — константы приложения, не клиентский ввод.
        additions = {
            "users": {
                "role": "TEXT NOT NULL DEFAULT 'user'",
                "department_id": "INTEGER CHECK(department_id IS NULL OR (typeof(department_id)='integer' AND department_id>0))",
            },
            "requests": {
                "private_note": "TEXT",
                "owner_id": "INTEGER REFERENCES users(id)",
                "department_id": "INTEGER CHECK(department_id IS NULL OR (typeof(department_id)='integer' AND department_id>0))",
                "status": "TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','closed'))",
            },
        }
        for table, fields in additions.items():
            existing = {r[1] for r in db.execute(f"PRAGMA table_info({table})")}
            for field, declaration in fields.items():
                if field not in existing:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN {field} {declaration}")
        db.execute("""
            CREATE TABLE IF NOT EXISTS request_comments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id INTEGER NOT NULL REFERENCES requests(id),
                author_id INTEGER NOT NULL REFERENCES users(id),
                text TEXT NOT NULL CHECK(length(text) BETWEEN 1 AND 2000)
            )
        """)
        db.execute("CREATE INDEX IF NOT EXISTS comments_request ON request_comments(request_id)")
        if db.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Нарушена ссылочная целостность")
        db.execute("PRAGMA user_version=8")


def import_legacy(auth_path: Path, requests_path: Path, target: Path) -> None:
    """Создать общую базу из v0.7, сохранив ID, хеши, сеансы и заявки.

    Это доверенная процедура развёртывания, не пользовательская операция.
    Файлы вложений остаются в прежнем каталоге. NULL владельцев/отделов
    старых заявок не заполняются предположениями.
    """
    auth_path, requests_path, target = map(Path, (auth_path, requests_path, target))
    if target.resolve() in {auth_path.resolve(), requests_path.resolve()}:
        raise ValueError("Целевая база должна отличаться от исходных")
    if target.exists():
        initialize_authorization(target)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    # Эксклюзивное создание исключает перезапись существующего файла.
    target.touch(exist_ok=False)
    try:
        AuthService(target).initialize()
        RequestRepository(target).initialize()
        with ExitStack() as stack:
            sources = []
            for path, tables in ((auth_path, ("users", "sessions")),
                                 (requests_path, ("requests",))):
                if path.exists():
                    source = stack.enter_context(closing(sqlite3.connect(path)))
                    source.execute("BEGIN IMMEDIATE")
                    sources.append((source, tables))
            db = stack.enter_context(closing(sqlite3.connect(target)))
            with db:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("BEGIN IMMEDIATE")
                for source, tables in sources:
                    for table in tables:
                        columns = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
                        names = ','.join(columns)
                        values = source.execute(f"SELECT {names} FROM {table}").fetchall()
                        marks = ','.join('?' for _ in columns)
                        db.executemany(f"INSERT INTO {table} ({names}) VALUES ({marks})", values)
                        if table == "requests":
                            seq = source.execute("SELECT seq FROM sqlite_sequence WHERE name='requests'").fetchone()
                            if seq:
                                db.execute("DELETE FROM sqlite_sequence WHERE name='requests'")
                                db.execute("INSERT INTO sqlite_sequence(name,seq) VALUES ('requests',?)", seq)
                if db.execute("PRAGMA foreign_key_check").fetchall():
                    raise ValueError("Нарушена ссылочная целостность исходной базы")
        initialize_authorization(target)
    except BaseException:
        target.unlink(missing_ok=True)
        raise
