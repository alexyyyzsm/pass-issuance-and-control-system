"""RBAC v0.8: текущая роль, владелец и вариант 15 в одной транзакции."""
from collections.abc import Callable
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3

from app.crypto_fields import load_data_key, validate_note, encrypt_field, decrypt_field
from app.safe_read import run_read
from app.storage.files import FileStore
from app.validation import load_request, _text

PERMISSIONS = {
    "user": frozenset({"request.create", "request.read"}),
    "operator": frozenset({"request.read", "request.close"}),
    "admin": frozenset({"role.assign"}),
    "specialist": frozenset({"request.add_comment"}),
}
ORDINARY_ROLES = ("user", "operator", "specialist")


class AccessDenied(PermissionError):
    """Сеанс, функция или объект недоступны."""


def allowed(role: str, action: str) -> bool:
    return (type(role) is str and type(action) is str
            and action in PERMISSIONS.get(role, frozenset()))


class AccessService:
    def __init__(self, database: Path, resolve_session: Callable[[str], int | None],
                 files: FileStore, data_key: bytes | None = None, *, audit=None):
        self.database = Path(database)
        self.resolve_session = resolve_session
        self.files = files
        self._data_key = data_key
        self.audit = audit

    @contextmanager
    def _operation(self, token: str, action: str, context=None):
        # AuthService.resolve сам обновляет сеанс: вызываем ДО BEGIN.
        uid = self.resolve_session(token)
        if type(uid) is not int or not 0 < uid <= 2**63 - 1:
            raise AccessDenied("Операция недоступна")
        if context is not None:
            context["actor"] = str(uid)
        with closing(sqlite3.connect(self.database, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("BEGIN IMMEDIATE")
            try:
                user = db.execute(
                    "SELECT id, role, active, department_id FROM users WHERE id=?",
                    (uid,),
                ).fetchone()
                if user is None or user["active"] != 1 or not allowed(user["role"], action):
                    raise AccessDenied("Операция недоступна")
                yield db, user
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def _check_id(value):
        if type(value) is not int or not 0 < value <= 2**63 - 1:
            raise ValueError("Некорректный идентификатор")

    @staticmethod
    def _request(db, request_id):
        AccessService._check_id(request_id)
        row = db.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
        if row is None:
            raise AccessDenied("Операция недоступна")
        return row

    @classmethod
    def _readable(cls, db, user, request_id):
        row = cls._request(db, request_id)
        if user["role"] == "user" and row["owner_id"] != user["id"]:
            raise AccessDenied("Операция недоступна")
        return row

    def create_request(self, token: str, raw: bytes, content: bytes | None = None, *, private_note: str | None = None) -> int:
        file_id = None
        try:
            with self._operation(token, "request.create") as (db, user):
                request = load_request(raw)
                note = validate_note(private_note)
                if request.attachment_key is None:
                    if content is not None:
                        raise ValueError("Вложение не объявлено")
                else:
                    if content is None:
                        raise ValueError("Отсутствует содержимое вложения")
                    # Авторизация и валидация выполнены до создания файла.
                    file_id = self.files.save(request.attachment_key, content)
                cursor = db.execute("""
                    INSERT INTO requests
                    (title, description, category, priority, reporter_ip,
                     attachment_key, file_id, owner_id, department_id, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'new')
                """, (request.title, request.description, request.category,
                      request.priority, request.reporter_ip, request.attachment_key,
                      file_id, user["id"], user["department_id"]))
                request_id = int(cursor.lastrowid)
                if note is not None:
                    protected = encrypt_field(note, str(request_id), self._data_key if self._data_key is not None else load_data_key())
                    db.execute("UPDATE requests SET private_note=? WHERE id=?", (protected, request_id))
            return request_id
        except BaseException:
            # Включая ошибку commit, а не только INSERT.
            if file_id is not None:
                try:
                    self.files.remove(file_id)
                except OSError as cleanup_error:
                    raise RuntimeError("Ошибка компенсационного удаления вложения") from cleanup_error
            raise

    def read_request(self, token: str, request_id: int) -> dict:
        if self.audit is None:
            return self._read_request(token, request_id, None)
        _, body = self.read_response(token, request_id, propagate=True)
        return body["data"]

    def read_response(self, token, resource_id, *, propagate=False, audit=None):
        context = {}
        return run_read(
            self.audit or audit, lambda _: self._read_request(token, resource_id, context),
            actor_id=lambda: context.get("actor"),
            resource_id=str(resource_id) if type(resource_id) is int else "[invalid]",
            propagate=propagate,
        )

    def _read_request(self, token, request_id, context):
        with self._operation(token, "request.read", context) as (db, user):
            row = dict(self._readable(db, user, request_id))
            if row.get("private_note") is not None:
                row["private_note"] = decrypt_field(row["private_note"], str(row["id"]), self._data_key if self._data_key is not None else load_data_key())
            row["comments"] = [dict(c) for c in db.execute(
                "SELECT id, author_id, text FROM request_comments WHERE request_id=? ORDER BY id",
                (request_id,),
            )]
            return row

    def read_attachment(self, token: str, request_id: int) -> bytes:
        with self._operation(token, "request.read") as (db, user):
            row = self._readable(db, user, request_id)
            if row["file_id"] is None or row["attachment_key"] is None:
                raise LookupError("У заявки нет вложения")
            return self.files.read(row["file_id"], row["attachment_key"])

    def close_request(self, token: str, request_id: int) -> None:
        with self._operation(token, "request.close") as (db, _):
            row = self._request(db, request_id)
            if row["status"] != "new":
                raise ValueError("Переход состояния недоступен")
            db.execute("UPDATE requests SET status='closed' WHERE id=?", (request_id,))

    def assign_role(self, token: str, target_id: int, role: str) -> None:
        with self._operation(token, "role.assign") as (db, actor):
            self._check_id(target_id)
            if type(role) is not str or role not in ORDINARY_ROLES or target_id == actor["id"]:
                raise AccessDenied("Операция недоступна")
            cursor = db.execute("""
                UPDATE users SET role=? WHERE id=? AND role IN (?, ?, ?) AND active=1
            """, (role, target_id, *ORDINARY_ROLES))
            if cursor.rowcount != 1:
                raise AccessDenied("Операция недоступна")

    def add_comment(self, token: str, request_id: int, text: str) -> int:
        with self._operation(token, "request.add_comment") as (db, user):
            row = self._request(db, request_id)
            department = user["department_id"]
            if (type(department) is not int or department <= 0
                    or type(row["department_id"]) is not int
                    or department != row["department_id"]):
                raise AccessDenied("Операция недоступна")
            if row["status"] != "new":
                raise ValueError("Комментарий допустим только для новой заявки")
            # Проектное решение: правила текста v0.5, NFC, 1–2000 символов.
            if type(text) is not str:
                raise ValueError("Ожидается текст комментария")
            value = _text(text, "comment", 1, 2000, multiline=True)
            cursor = db.execute("""
                INSERT INTO request_comments(request_id, author_id, text) VALUES (?, ?, ?)
            """, (request_id, user["id"], value))
            return int(cursor.lastrowid)
