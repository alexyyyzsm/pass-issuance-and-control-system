"""Демонстрация безопасного сохранения заявки, вложения и передачи аргумента."""
from __future__ import annotations

import json
from pathlib import Path

from app.repositories.requests import RequestRepository
from app.security.safe_command import safe_argument
from app.services.request_service import RequestService
from app.storage.files import FileStore
from app.validation import load_request


def main() -> int:
    root = Path(__file__).resolve().parent
    repository = RequestRepository(root / "data" / "requests.sqlite3")
    repository.initialize()
    files = FileStore(root / "private_data" / "attachments")
    service = RequestService(repository, files)

    payload = {
        "title": "Ошибка сетевого сервиса",
        "description": "На сервере обнаружены неполадки, требуется диагностика.",
        "category": "network",
        "priority": 3,
        "reporter_ip": "192.0.2.10",
        "attachment_key": "log",
    }
    validated = load_request(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    content = b"INFO Service started\n"
    request_id = service.save_validated_request(validated, content)
    record = repository.get(request_id)
    print("ID заявки:", request_id)
    print("Вложение сохранено:", record is not None and record["file_id"] is not None)
    print("Содержимое совпадает:", service.read_attachment(request_id) == content)
    print("Строка передана как данные:", safe_argument("example; echo TEST"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
