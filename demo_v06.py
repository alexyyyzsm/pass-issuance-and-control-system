"""Демонстрация v0.6 через защищённый сервис v0.8, на временных данных."""
import json
import secrets
import tempfile
from pathlib import Path
from app.application import open_application
from app.security.safe_command import safe_argument


def main() -> int:
    with tempfile.TemporaryDirectory() as directory:
        auth, service = open_application(Path(directory))
        password = secrets.token_urlsafe(24)
        auth.register("demo_v06", password)
        token = auth.login("demo_v06", password)
        raw = json.dumps({
            "title": "Ошибка сетевого сервиса",
            "description": "На сервере обнаружены неполадки, требуется диагностика.",
            "category": "network", "priority": 3,
            "reporter_ip": "192.0.2.10", "attachment_key": "log",
        }, ensure_ascii=False).encode("utf-8")
        content = b"INFO Service started\n"
        request_id = service.create_request(token, raw, content)
        record = service.read_request(token, request_id)
        assert record["file_id"] is not None
        assert service.read_attachment(token, request_id) == content
        print("ID заявки:", request_id)
        print("Вложение сохранено:", record["file_id"] is not None)
        print("Содержимое совпадает:", service.read_attachment(token, request_id) == content)
        print("Строка передана как данные:", safe_argument("example; echo TEST"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
