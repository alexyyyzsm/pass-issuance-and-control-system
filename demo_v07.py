"""Повторяемая локальная демонстрация; секретные значения не печатаются."""
from pathlib import Path
import argparse
import sqlite3
import sys
import tempfile

from app.auth import AuthService


def show_recovery_code(code):
    """Однократная локальная выдача: код не попадает в stdout и журналы."""
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.withdraw()
    try:
        messagebox.showinfo(
            "Учебный резервный код — однократная выдача",
            "Код временной учебной записи:\n\n" + code
            + "\n\nПосле закрытия окна код будет использован для восстановления"
            + " и погашен. Не делайте снимок этого окна.", parent=root)
    finally:
        root.destroy()


def recovery_demo(*, reveal=False):
    """Временная база: выдача кода, восстановление и отзыв прежнего сеанса."""
    if reveal and (not sys.stdin.isatty() or not sys.stdout.isatty()):
        raise ValueError("Показ кода разрешён только при локальном интерактивном запуске")
    with tempfile.TemporaryDirectory() as directory:
        auth = AuthService(Path(directory) / "users.sqlite3")
        auth.initialize()
        uid, code = auth.register("student_15", "Учебная временная фраза 2026!")
        token = auth.login("student_15", "Учебная временная фраза 2026!")
        if reveal:
            show_recovery_code(code)
        next_code = auth.reset_password("student_15", code, "Новая временная фраза 2026!")
        assert next_code is not None
        assert auth.resolve(token) is None
        assert auth.reset_password("student_15", code, "Ещё одна учебная фраза 2026!") is None
        new_token = auth.login("student_15", "Новая временная фраза 2026!")
        assert auth.resolve(new_token) == uid
        auth.logout(new_token)
        print("Recovery successful; old session revoked; old code rejected")
        print("New password accepted; temporary database removed on exit")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery-demo", action="store_true",
                        help="проверить восстановление на временной базе")
    parser.add_argument("--show-recovery-code", action="store_true",
                        help="однократно показать код в локальном окне (только с --recovery-demo)")
    args = parser.parse_args()
    if args.show_recovery_code and not args.recovery_demo:
        parser.error("--show-recovery-code требует --recovery-demo")
    if args.recovery_demo:
        return recovery_demo(reveal=args.show_recovery_code)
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
