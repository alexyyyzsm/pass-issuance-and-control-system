"""Безопасная валидация JSON-заявок для практической работы № 5."""
import ipaddress
import json
import unicodedata
from dataclasses import dataclass

MAX_REQUEST_BYTES = 8192
ALLOWED_CATEGORIES = {"access", "other", "software", "network"}
ALLOWED_ATTACHMENTS = {"log", "screenshot", "report"}
REQUIRED_FIELDS = {"title", "description", "category", "priority"}
OPTIONAL_FIELDS = {"reporter_ip", "attachment_key"}

# Вариант 15: адреса из этих диапазонов запрещены как адреса заявителя.
# Политика намеренно явная и тестируемая; при требованиях преподавателя
# список можно уточнить, не меняя общий механизм валидации.
DENIED_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",       # текущая сеть / неуказанные назначения
        "127.0.0.0/8",     # loopback IPv4
        "169.254.0.0/16",  # link-local IPv4
        "224.0.0.0/4",     # multicast IPv4
        "::/128",          # unspecified IPv6
        "::1/128",         # loopback IPv6
        "fe80::/10",       # link-local IPv6
        "ff00::/8",        # multicast IPv6
    )
)

class ValidationError(ValueError):
    """Ошибка проверки входных данных с безопасным описанием."""
    def __init__(self, field: str, message: str):
        self.field = field
        super().__init__(message)

@dataclass(frozen=True, slots=True)
class ValidatedRequest:
    title: str
    description: str
    category: str
    priority: int
    reporter_ip: str | None
    attachment_key: str | None

def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError("$", "В JSON обнаружены повторяющиеся ключи")
        result[key] = value
    return result

def _reject_constant(value):
    raise ValidationError("$", "Недопустимое числовое значение в JSON")

def _text(value, field, minimum, maximum, multiline=False):
    if not isinstance(value, str):
        raise ValidationError(field, "Ожидается строка")
    try:
        normalized = unicodedata.normalize("NFC", value.replace("\r\n", "\n").strip())
        normalized.encode("utf-8", errors="strict")
    except (UnicodeError, ValueError) as exc:
        raise ValidationError(field, "Некорректный текст") from exc
    for char in normalized:
        if unicodedata.category(char) in {"Cc", "Cf", "Cs"}:
            if not (multiline and char == "\n"):
                raise ValidationError(field, "Недопустимый управляющий символ")
        if not multiline and char in {"\u2028", "\u2029"}:
            raise ValidationError(field, "Перенос строки недопустим")
    if not minimum <= len(normalized) <= maximum:
        raise ValidationError(field, f"Допустимая длина: {minimum}–{maximum}")
    return normalized

def _validate_reporter_ip(value):
    if value is None:
        return None
    value = _text(value, "reporter_ip", 2, 45)
    if "%" in value:
        raise ValidationError("reporter_ip", "Зона IPv6 не поддерживается")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValidationError("reporter_ip", "Некорректный IP-адрес") from exc
    if any(address.version == network.version and address in network for network in DENIED_NETWORKS):
        raise ValidationError("reporter_ip", "IP-адрес относится к запрещённому сетевому диапазону")
    return str(address)

def load_request(raw: bytes) -> ValidatedRequest:
    if not isinstance(raw, bytes):
        raise ValidationError("$", "Ожидается JSON в виде байтов")
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValidationError("$", "Превышен допустимый размер запроса")
    try:
        payload = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except ValidationError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ValidationError("$", "Некорректный JSON или кодировка UTF-8") from exc
    if not isinstance(payload, dict):
        raise ValidationError("$", "Ожидается JSON-объект")
    if REQUIRED_FIELDS - payload.keys():
        raise ValidationError("$", "Отсутствуют обязательные поля")
    if payload.keys() - (REQUIRED_FIELDS | OPTIONAL_FIELDS):
        raise ValidationError("$", "Обнаружены неизвестные поля")

    title = _text(payload["title"], "title", 5, 100)
    description = _text(payload["description"], "description", 20, 2000, multiline=True)
    category = _text(payload["category"], "category", 1, 30).casefold()
    if category not in ALLOWED_CATEGORIES:
        raise ValidationError("category", "Неизвестная категория")
    priority = payload["priority"]
    if type(priority) is not int or not 1 <= priority <= 5:
        raise ValidationError("priority", "Приоритет должен быть целым числом от 1 до 5")

    reporter_ip = _validate_reporter_ip(payload.get("reporter_ip"))
    attachment_key = payload.get("attachment_key")
    if attachment_key is not None:
        attachment_key = _text(attachment_key, "attachment_key", 1, 20)
        if attachment_key not in ALLOWED_ATTACHMENTS:
            raise ValidationError("attachment_key", "Неизвестный идентификатор вложения")

    return ValidatedRequest(
        title=title,
        description=description,
        category=category,
        priority=priority,
        reporter_ip=reporter_ip,
        attachment_key=attachment_key,
    )
