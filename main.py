"""Безопасная CLI-точка входа для проверки JSON-заявки."""
import json
import sys
from app.validation import MAX_REQUEST_BYTES, ValidationError, load_request

def main() -> int:
    from app.crypto_fields import load_data_key
    try:
        load_data_key()
    except ValueError:
        print("Некорректная конфигурация ключа данных")
        raise SystemExit(2)
    from app.cli import startup
    return startup(dispatch)


def dispatch(audit):
    if len(sys.argv) > 1:
        from app.cli import run
        return run(sys.argv[1:], audit=audit)
    # Режим v0.5 только проверяет JSON, не читает и не сохраняет заявки.
    raw = sys.stdin.buffer.read(MAX_REQUEST_BYTES + 1)
    try:
        request = load_request(raw)
    except ValidationError as exc:
        print(json.dumps(
            {"status": "rejected", "field": exc.field, "message": str(exc)},
            ensure_ascii=False,
        ))
        return 2
    print(json.dumps({
        "status": "accepted",
        "category": request.category,
        "priority": request.priority,
        "attachment": request.attachment_key is not None,
    }, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
