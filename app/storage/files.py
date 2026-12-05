"""Хранилище вложений с внутренними ID, лимитами и проверкой содержимого."""
from __future__ import annotations

import os
import re
import secrets
import stat
import unicodedata
from pathlib import Path

MAX_BYTES = 1_048_576  # 1 МиБ по методичке
ALLOWED_KINDS = frozenset({"log", "report", "screenshot"})
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


class FileValidationError(ValueError):
    """Вложение не прошло проверку безопасности."""


def check_file(kind: str, data: bytes) -> None:
    """Проверить разрешённую категорию, тип, размер и сигнатуру содержимого."""
    if type(kind) is not str or kind not in ALLOWED_KINDS:
        raise FileValidationError("Категория файла запрещена")
    if type(data) is not bytes:
        raise FileValidationError("Содержимое файла должно иметь тип bytes")
    if not 0 < len(data) <= MAX_BYTES:
        raise FileValidationError("Размер файла должен составлять от 1 байта до 1 МиБ")

    if kind == "log":
        try:
            decoded = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise FileValidationError("Журнал должен быть корректным UTF-8") from exc
        if b"\x00" in data:
            raise FileValidationError("Нулевой байт в журнале запрещён")
        # Вариант 15 — границы размера; для журнального текста также
        # отсекаем управляющие символы, кроме TAB, LF и CR.
        for char in decoded:
            if unicodedata.category(char) in {"Cc", "Cs"} and char not in "\t\n\r":
                raise FileValidationError("Управляющий символ в журнале запрещён")
    elif kind == "report":
        if not data.startswith(b"%PDF-"):
            raise FileValidationError("Содержимое не похоже на PDF: отсутствует сигнатура %PDF-")
    elif kind == "screenshot":
        if not data.startswith(PNG_SIGNATURE):
            raise FileValidationError("Содержимое не похоже на PNG: неверная сигнатура")


class FileStore:
    """Сохранение файлов только под внутренними случайными идентификаторами."""
    _ID_RE = re.compile(r"[0-9a-f]{32}\Z")

    def __init__(self, root: Path | str):
        requested_root = Path(root)
        requested_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root = requested_root.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("Корень файлового хранилища должен быть каталогом")

    def _path(self, file_id: str) -> Path:
        if type(file_id) is not str or self._ID_RE.fullmatch(file_id) is None:
            raise FileValidationError("Некорректный внутренний идентификатор файла")
        # Пользовательское значение не участвует в построении физического пути,
        # кроме строго проверенного hex-ID фиксированной длины.
        return self.root / f"{file_id}.bin"

    def save(self, kind: str, data: bytes) -> str:
        check_file(kind, data)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        for _ in range(5):
            file_id = secrets.token_hex(16)
            path = self._path(file_id)
            try:
                fd = os.open(path, flags, 0o600)
            except FileExistsError:
                # При коллизии существующий файл не открывается и не перезаписывается.
                continue
            try:
                with os.fdopen(fd, "wb") as stream:
                    stream.write(data)
                    stream.flush()
            except BaseException:
                # Если запись этого только что созданного файла не завершилась,
                # пробуем удалить частичный результат, не скрывая исходную ошибку.
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
                raise
            return file_id
        raise FileValidationError("Не удалось сгенерировать свободный идентификатор файла")

    def read(self, file_id: str, kind: str | None = None) -> bytes:
        path = self._path(file_id)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise FileValidationError("Объект хранилища не является обычным файлом")
            if not 0 < info.st_size <= MAX_BYTES:
                raise FileValidationError("Недопустимый размер сохранённого файла")
            data = stream.read(MAX_BYTES + 1)
            if not 0 < len(data) <= MAX_BYTES:
                raise FileValidationError("Размер прочитанного файла превышает лимит")
        if kind is not None:
            check_file(kind, data)
        return data

    def remove(self, file_id: str) -> None:
        """Удалить только файл с корректным внутренним ID."""
        self._path(file_id).unlink(missing_ok=True)
