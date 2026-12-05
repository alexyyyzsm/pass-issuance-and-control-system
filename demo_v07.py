"""Повторяемая локальная демонстрация; секретные значения не печатаются."""
from pathlib import Path
import sqlite3

from app.auth import AuthService


def main():
    auth = AuthService(Path(__file__).resolve().parent / "data" / "users.sqlite3")
    auth.initialize()
    print("SQLite initialized; PBKDF2 rounds:", auth.rounds)
    # Публичные учебные данные, не пароль реальной учётной записи.
    login = "student_15"
    password = "Длинная учебная фраза 2026!"
    try:
        user_id, recovery_code = auth.register(login, password)
        print("Demo user created:", user_id)
        print("Recovery code generated; secret output disabled")
        # API возвращает код вызывающему владельцу. В безопасной демонстрации
        # он не выводится, не сохраняется и далее не используется.
        del recovery_code
    except sqlite3.IntegrityError:
        print("Demo user already exists")
    token = auth.login(login, password)
    if token is None:
        print("Login denied: demo account password/state differs")
        return 1
    print("Login successful")
    print("Resolved user_id:", auth.resolve(token))
    auth.logout(token)
    print("After logout:", auth.resolve(token))
    print("Unknown user (variant 15):", auth.login("absent_15", password))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
