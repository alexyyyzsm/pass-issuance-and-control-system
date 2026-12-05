"""Безопасный пример передачи пользовательской строки внешнему процессу."""
from __future__ import annotations

import subprocess
import sys

MAX_ARGUMENT_LENGTH = 200


def safe_argument(value: str, timeout: float = 5.0) -> str:
    if type(value) is not str or len(value) > MAX_ARGUMENT_LENGTH or "\x00" in value:
        raise ValueError("Недопустимый аргумент процесса")
    if type(timeout) not in (int, float) or timeout <= 0 or timeout > 5:
        raise ValueError("Тайм-аут должен быть больше 0 и не превышать 5 секунд")

    completed = subprocess.run(
        [sys.executable, "-c", "import sys; print(repr(sys.argv[1]))", value],
        shell=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
        timeout=timeout,
        check=True,
    )
    return completed.stdout.strip()
