"""Доверенный внутренний API v0.6. Для внешних операций используйте AccessService."""
from __future__ import annotations

from app.repositories.requests import RequestRepository
from app.storage.files import FileStore
from app.validation import ValidatedRequest


class RequestService:
    def __init__(self, repository: RequestRepository, files: FileStore):
        self.repository = repository
        self.files = files

    def save_validated_request(self, request: ValidatedRequest, content: bytes | None = None) -> int:
        """Сохранить вложение, затем заявку; при сбое БД компенсировать файл."""
        self.repository._require_legacy()
        if not isinstance(request, ValidatedRequest):
            raise TypeError("Ожидается ValidatedRequest")
        if request.attachment_key is None:
            if content is not None:
                raise ValueError("Содержимое передано, но attachment_key не задан")
            return self.repository.add(request)
        if content is None:
            raise ValueError("Для заявки с вложением необходимо передать содержимое")

        file_id = self.files.save(request.attachment_key, content)
        try:
            return self.repository.add(request, file_id)
        except Exception as original_error:
            try:
                self.files.remove(file_id)
            except Exception as cleanup_error:
                raise RuntimeError(
                    "Не удалось сохранить заявку и удалить созданное вложение; "
                    f"внутренний file_id={file_id}"
                ) from cleanup_error
            raise

    def read_attachment(self, request_id: int) -> bytes:
        self.repository._require_legacy()
        record = self.repository.get(request_id)
        if record is None:
            raise LookupError("Заявка не найдена")
        if record["attachment_key"] is None or record["file_id"] is None:
            raise LookupError("У заявки нет вложения")
        return self.files.read(record["file_id"], record["attachment_key"])
