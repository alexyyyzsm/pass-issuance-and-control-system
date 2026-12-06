"""Воспроизводимая демонстрация варианта 15 на синтетических данных."""
import json
import secrets
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

from app.application import open_application
from app.authorization import AccessDenied


def main() -> int:
    with tempfile.TemporaryDirectory() as directory:
        auth, access = open_application(Path(directory))
        users, tokens = {}, {}
        for name in ("alice", "bravo", "specialist", "admin", "operator"):
            password = secrets.token_urlsafe(24)
            users[name], _ = auth.register(name, password)
            tokens[name] = auth.login(name, password)
            if not tokens[name]:
                raise AssertionError("Ошибка входа")

        def sql(query, args=()):
            with closing(sqlite3.connect(auth.database)) as db, db:
                return db.execute(query, args).fetchall()

        def snapshot():
            return tuple(sql(f"SELECT * FROM {table} ORDER BY id")
                         for table in ("users", "requests", "request_comments"))

        def check(label, result):
            if result is not True:
                raise AssertionError(label)
            print("PASS:", label)

        def denied(label, action, error=AccessDenied):
            before = snapshot()
            try:
                action()
            except error:
                check(label, snapshot() == before)
            else:
                raise AssertionError(label + ": ожидался отказ")

        # Доверенная локальная подготовка стенда, не параметры регистрации.
        sql("UPDATE users SET department_id=10")
        sql("UPDATE users SET department_id=20 WHERE id=?", (users["bravo"],))
        for name in ("admin", "operator"):
            sql("UPDATE users SET role=? WHERE id=?", (name, users[name]))
        check("Регистрация и реальные сеансы пяти пользователей", len(set(tokens.values())) == 5)
        raw = json.dumps(dict(title="Заявка на пропуск", description="Оформить учебный пропуск в подразделение.",
                              category="access", priority=2)).encode()
        rid = access.create_request(tokens["alice"], raw)
        foreign = access.create_request(tokens["bravo"], raw)
        row = access.read_request(tokens["alice"], rid)
        check("Серверный владелец и подразделение", (row["owner_id"], row["department_id"]) == (users["alice"], 10))
        check("Чтение собственной заявки", row["id"] == rid)
        denied("Запрет чужого чтения без изменения данных", lambda: access.read_request(tokens["alice"], foreign))
        denied("Администратор не читает заявки", lambda: access.read_request(tokens["admin"], rid))
        access.assign_role(tokens["admin"], users["specialist"], "specialist")
        check("Администратор назначает specialist", sql("SELECT role FROM users WHERE id=?", (users["specialist"],)) == [("specialist",)])
        cid = access.add_comment(tokens["specialist"], rid, "Подразделение подтвердило заявку")
        check("Комментарий к новой заявке своего подразделения", sql("SELECT request_id,author_id FROM request_comments WHERE id=?", (cid,)) == [(rid,users["specialist"])])
        denied("Запрет комментария другого подразделения", lambda: access.add_comment(tokens["specialist"], foreign, "Отказ"))
        access.close_request(tokens["operator"], rid)
        denied("Запрет комментария закрытой заявки", lambda: access.add_comment(tokens["specialist"], rid, "Отказ"), ValueError)
        missing = access.create_request(tokens["alice"], raw)
        sql("UPDATE requests SET department_id=NULL WHERE id=?", (missing,))
        denied("Отсутствующий отдел заявки не даёт доступа", lambda: access.add_comment(tokens["specialist"], missing, "Отказ"))
        fresh = access.create_request(tokens["alice"], raw)
        sql("UPDATE users SET department_id=NULL WHERE id=?", (users["specialist"],))
        denied("Отсутствующий отдел специалиста не даёт доступа", lambda: access.add_comment(tokens["specialist"], fresh, "Отказ"))
        sql("UPDATE users SET department_id=10 WHERE id=?", (users["specialist"],))
        access.assign_role(tokens["admin"], users["specialist"], "user")
        check("Прежний сеанс действует после отзыва роли", auth.resolve(tokens["specialist"]) == users["specialist"])
        denied("Отзыв specialist учитывается с прежним токеном", lambda: access.add_comment(tokens["specialist"], fresh, "Отказ"))
        denied("Недействительный токен отклонён", lambda: access.read_request("bad", rid))
        auth.logout(tokens["alice"])
        denied("Отозванный через logout сеанс отклонён", lambda: access.read_request(tokens["alice"], rid))
        check("Сохранён только разрешённый комментарий", sql("SELECT count(*) FROM request_comments") == [(1,)])
    print("ИТОГ: 16 проверок выполнены успешно; временный стенд удалён.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
