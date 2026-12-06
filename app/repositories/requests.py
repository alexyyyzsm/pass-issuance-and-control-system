"""Безопасный слой доступа к заявкам в SQLite (версия v0.6)."""
from __future__ import annotations

import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from app.validation import ValidatedRequest


class RequestRepository:
    """Репозиторий заявок: SQL-команды отделены от пользовательских значений."""

    CATEGORIES = frozenset({"network", "software", "access", "other"})
    SORT = {
        "newest": "id DESC",
        "priority": "priority DESC, id DESC",
    }
    FILE_ID_PATTERN = re.compile(r"[0-9a-f]{32}\Z")

    def __init__(self, database: Path | str):
        self.database = Path(database)

    def connect(self) -> sqlite3.Connection:
        self.database.parent.mkdir(parents=True, exist_ok=True)
        return sqlite3.connect(self.database, timeout=5)

    def _require_legacy(self) -> None:
        """Внутренний API v0.6 не обслуживает защищённую базу v0.8."""
        with closing(self.connect()) as conn:
            if conn.execute("PRAGMA user_version").fetchone()[0] >= 8:
                raise PermissionError("Используйте AccessService для базы v0.8")

    def initialize(self) -> None:
        """Создать таблицу и ограничения целостности, если их ещё нет."""
        with closing(self.connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS requests (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    title TEXT NOT NULL
                        CHECK(length(title) BETWEEN 5 AND 100),
                    description TEXT NOT NULL
                        CHECK(length(description) BETWEEN 20 AND 2000),
                    category TEXT NOT NULL
                        CHECK(category IN ('network','software','access','other')),
                    priority INTEGER NOT NULL
                        CHECK(typeof(priority) = 'integer' AND priority BETWEEN 1 AND 5),
                    reporter_ip TEXT,
                    attachment_key TEXT
                        CHECK(attachment_key IS NULL OR attachment_key IN ('log','report','screenshot')),
                    file_id TEXT UNIQUE,
                    CHECK(
                        (attachment_key IS NULL AND file_id IS NULL)
                        OR
                        (attachment_key IS NOT NULL AND file_id IS NOT NULL
                         AND length(file_id) = 32 AND file_id NOT GLOB '*[^0-9a-f]*')
                    )
                )
                """
            )

    @staticmethod
    def _validate_file_id(file_id: str | None) -> None:
        if file_id is not None and (
            type(file_id) is not str
            or RequestRepository.FILE_ID_PATTERN.fullmatch(file_id) is None
        ):
            raise ValueError("Некорректный file_id")

    def add(self, request: ValidatedRequest, file_id: str | None = None) -> int:
        """Сохранить объект, уже прошедший load_request()."""
        self._require_legacy()
        if not isinstance(request, ValidatedRequest):
            raise TypeError("Нужен объект ValidatedRequest")
        # Defense in depth: dataclass можно создать напрямую, минуя load_request().
        if (type(request.title) is not str or not 5 <= len(request.title) <= 100
                or type(request.description) is not str
                or not 20 <= len(request.description) <= 2000):
            raise ValueError("Недопустимая длина или тип текстового поля")
        if type(request.category) is not str or request.category not in self.CATEGORIES:
            raise ValueError("Недопустимая категория")
        if type(request.priority) is not int or not 1 <= request.priority <= 5:
            raise ValueError("Приоритет должен быть целым числом от 1 до 5")
        if request.reporter_ip is not None and type(request.reporter_ip) is not str:
            raise ValueError("reporter_ip должен быть строкой или None")
        if request.attachment_key is not None and (
            type(request.attachment_key) is not str
            or request.attachment_key not in {"log", "report", "screenshot"}
        ):
            raise ValueError("Недопустимый ключ вложения")
        self._validate_file_id(file_id)
        if (request.attachment_key is None) != (file_id is None):
            raise ValueError("Ключ вложения и file_id должны быть согласованы")
        with closing(self.connect()) as conn, conn:
            cursor = conn.execute(
                """
                INSERT INTO requests
                    (title, description, category, priority, reporter_ip, attachment_key, file_id)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (request.title, request.description, request.category, request.priority,
                 request.reporter_ip, request.attachment_key, file_id),
            )
            return int(cursor.lastrowid)

    def get(self, request_id: int) -> dict[str, Any] | None:
        self._require_legacy()
        if type(request_id) is not int or request_id < 1:
            raise ValueError("ID заявки должен быть положительным целым числом")
        with closing(self.connect()) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute("SELECT * FROM requests WHERE id = ?", (request_id,)).fetchone()
            return dict(row) if row is not None else None

    def list_category(self, category: str, sort: str = "newest", limit: int = 20) -> list[dict[str, Any]]:
        self._require_legacy()
        if type(category) is not str or category not in self.CATEGORIES:
            raise ValueError("Недопустимая категория")
        if type(sort) is not str or sort not in self.SORT:
            raise ValueError("Недопустимый вариант сортировки")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("LIMIT должен быть целым числом от 1 до 100")
        # ORDER BY нельзя безопасно передавать как обычный SQL-параметр.
        # Поэтому его значение выбирается только из статического allowlist.
        order_by = self.SORT[sort]
        with closing(self.connect()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT * FROM requests WHERE category = ? ORDER BY {order_by} LIMIT ?",
                (category, limit),
            ).fetchall()
            return [dict(row) for row in rows]

    def set_priority(self, request_id: int, priority: int) -> bool:
        self._require_legacy()
        if (type(request_id) is not int or request_id < 1
                or type(priority) is not int or not 1 <= priority <= 5):
            raise ValueError("ID или приоритет вне допустимого диапазона")
        with closing(self.connect()) as conn, conn:
            cursor = conn.execute(
                "UPDATE requests SET priority = ? WHERE id = ?", (priority, request_id)
            )
            return cursor.rowcount == 1

    def delete_unattached(self, request_id: int) -> bool:
        """Удалить только заявку без файла, защитив проверку от гонки в SQLite."""
        self._require_legacy()
        if type(request_id) is not int or request_id < 1:
            raise ValueError("ID заявки должен быть положительным целым числом")
        with closing(self.connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT file_id FROM requests WHERE id = ?", (request_id,)).fetchone()
            if row is None:
                return False
            if row[0] is not None:
                raise ValueError("Заявку с вложением нельзя удалить без удаления файла")
            cursor = conn.execute(
                "DELETE FROM requests WHERE id = ? AND file_id IS NULL", (request_id,)
            )
            return cursor.rowcount == 1
