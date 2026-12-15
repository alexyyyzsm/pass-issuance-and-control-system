"""Граница выдачи данных. До подтверждения записи результат остаётся внутри."""
import sys
from uuid import uuid4

from app.audit_log import AuditUnavailable
from app.crypto_fields import ProtectedFieldError

MESSAGES = {
    403: ("ACCESS_DENIED", "Доступ запрещён"),
    500: ("REQUEST_FAILED", "Не удалось выполнить запрос"),
    503: ("SERVICE_UNAVAILABLE", "Операция временно недоступна"),
}


def failure(status, request_id):
    if status == 503:
        print(f"AUDIT_WRITE_FAILED request_id={request_id}", file=sys.stderr)
    code, message = MESSAGES[status]
    return status, {"code": code, "message": message, "request_id": request_id}


def run_read(audit, operation, *, actor_id, resource_id, propagate=False):
    from app.authorization import AccessDenied

    request_id = uuid4().hex
    if audit is None:
        return failure(503, request_id)
    error = None
    try:
        value = operation(request_id)
    except AccessDenied as exc:
        status, event_code, error = 403, "ACCESS_REJECT", exc
    except ProtectedFieldError as exc:
        status, event_code, error = 500, "DATA_INTEGRITY_ERROR", exc
    except Exception as exc:
        status, event_code, error = 500, "INTERNAL_ERROR", exc
    else:
        status, event_code = 200, "READ_OK"

    try:
        audit.emit(event_code, request_id,
                   actor_id=actor_id() if callable(actor_id) else actor_id,
                   resource_id=resource_id)
    except AuditUnavailable:
        result = failure(503, request_id)
        if propagate:
            raise
        return result
    # Для прежнего внутрипроцессного API сохраняем тип исключения.
    if propagate and error is not None:
        raise error
    if status == 200:
        return status, {"request_id": request_id, "data": value}
    return failure(status, request_id)
