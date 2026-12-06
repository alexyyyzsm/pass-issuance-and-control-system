"""20 базовых, 15 индивидуальных и интеграционные проверки v0.8.

Все проверки используют реальные серверные сеансы AuthService.
"""
import io
import json
import sqlite3
import tempfile
import threading
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from app.auth import AuthService
from app.authorization import AccessDenied, AccessService, allowed
from app.migrations import initialize_authorization, import_legacy
from app.repositories.requests import RequestRepository
from app.services.request_service import RequestService
from app.storage.files import FileStore
from app.validation import load_request


def payload(**extra):
    value = dict(title="Заявка на пропуск", description="Прошу оформить учебный пропуск в подразделение.",
                 category="access", priority=2)
    value.update(extra)
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.database = self.root / "test.sqlite3"
        self.now = [1000.0]
        self.auth = AuthService(self.database, clock=lambda: self.now[0], rounds=1000)
        self.auth.initialize()
        initialize_authorization(self.database)
        self.uid, self.tokens = {}, {}
        for name in ("alice", "bravo", "operator", "admin", "specialist", "admin_two"):
            password = "Synthetic password " + name
            self.uid[name], _ = self.auth.register(name, password)
            self.tokens[name] = self.auth.login(name, password)
        self.sql("UPDATE users SET department_id=10")
        self.sql("UPDATE users SET department_id=20 WHERE id=?", (self.uid["bravo"],))
        for name in ("operator", "admin", "specialist", "admin_two"):
            self.sql("UPDATE users SET role=? WHERE id=?",
                     ("admin" if name == "admin_two" else name, self.uid[name]))
        self.files = FileStore(self.root / "files")
        self.service = AccessService(self.database, self.auth.resolve, self.files)
        self.rid = self.service.create_request(self.tokens["alice"], payload())
        self.foreign = self.service.create_request(self.tokens["bravo"], payload())

    def sql(self, query, params=()):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute("PRAGMA foreign_keys=ON")
            return db.execute(query, params).fetchall()

    def snapshot(self):
        # resolve() вправе менять last_seen и удалять истёкшие сеансы.
        return tuple((table, self.sql(f"SELECT * FROM {table} ORDER BY id"))
                     for table in ("users", "requests", "request_comments"))

    def denied(self, action, error=AccessDenied):
        before = self.snapshot()
        files = {p.name: p.read_bytes() for p in self.files.root.iterdir()}
        with self.assertRaises(error) as caught:
            action()
        self.assertEqual(before, self.snapshot())
        self.assertEqual(files, {p.name: p.read_bytes() for p in self.files.root.iterdir()})
        return str(caught.exception)

    def test_01_owner_reads(self):
        self.assertEqual(self.service.read_request(self.tokens["alice"], self.rid)["owner_id"], self.uid["alice"])

    def test_02_foreign_object_denied(self):
        self.denied(lambda: self.service.read_request(self.tokens["alice"], self.foreign))

    def test_03_operator_reads(self):
        self.assertEqual(self.service.read_request(self.tokens["operator"], self.foreign)["id"], self.foreign)

    def test_04_operator_closes(self):
        self.service.close_request(self.tokens["operator"], self.rid)
        self.assertEqual(self.sql("SELECT status FROM requests WHERE id=?", (self.rid,)), [("closed",)])

    def test_05_user_cannot_close(self):
        self.denied(lambda: self.service.close_request(self.tokens["alice"], self.rid))

    def test_06_owner_and_department_set_by_server(self):
        row = self.service.read_request(self.tokens["alice"], self.rid)
        self.assertEqual((row["owner_id"], row["department_id"], row["status"]), (self.uid["alice"], 10, "new"))

    def test_07_owner_cannot_be_supplied(self):
        self.denied(lambda: self.service.create_request(self.tokens["alice"], payload(), owner_id=2), TypeError)

    def test_08_admin_cannot_read(self):
        self.denied(lambda: self.service.read_request(self.tokens["admin"], self.rid))

    def test_09_admin_assigns_operator(self):
        self.service.assign_role(self.tokens["admin"], self.uid["bravo"], "operator")
        self.assertEqual(self.service.read_request(self.tokens["bravo"], self.rid)["id"], self.rid)

    def test_10_user_cannot_assign(self):
        self.denied(lambda: self.service.assign_role(self.tokens["alice"], self.uid["alice"], "operator"))

    def test_11_operator_cannot_assign(self):
        self.denied(lambda: self.service.assign_role(self.tokens["operator"], self.uid["bravo"], "operator"))

    def test_12_admin_role_not_issued(self):
        self.denied(lambda: self.service.assign_role(self.tokens["admin"], self.uid["alice"], "admin"))

    def test_13_admin_accounts_not_changed(self):
        for name in ("admin", "admin_two"):
            with self.subTest(name=name):
                self.denied(lambda: self.service.assign_role(self.tokens["admin"], self.uid[name], "user"))

    def test_14_permissions_refreshed_same_session(self):
        self.service.read_request(self.tokens["operator"], self.rid)
        self.service.assign_role(self.tokens["admin"], self.uid["operator"], "user")
        self.assertEqual(self.auth.resolve(self.tokens["operator"]), self.uid["operator"])
        self.denied(lambda: self.service.close_request(self.tokens["operator"], self.rid))

    def test_15_invalid_and_revoked_session(self):
        self.denied(lambda: self.service.read_request("bad", self.rid))
        self.auth.logout(self.tokens["alice"])
        self.denied(lambda: self.service.read_request(self.tokens["alice"], self.rid))

    def test_16_inactive_account(self):
        self.sql("UPDATE users SET active=0 WHERE id=?", (self.uid["alice"],))
        self.denied(lambda: self.service.create_request(self.tokens["alice"], payload()))

    def test_17_unknown_role(self):
        self.sql("UPDATE users SET role='unknown' WHERE id=?", (self.uid["alice"],))
        self.denied(lambda: self.service.read_request(self.tokens["alice"], self.rid))

    def test_18_unknown_permission(self):
        for role in ("user", "operator", "admin", "specialist", "unknown", None, []):
            with self.subTest(role=role):
                self.assertFalse(allowed(role, "request.export"))
        self.assertFalse(allowed("admin", []))

    def test_19_missing_and_foreign_have_same_denial(self):
        a = self.denied(lambda: self.service.read_request(self.tokens["alice"], 999))
        b = self.denied(lambda: self.service.read_request(self.tokens["alice"], self.foreign))
        self.assertEqual(a, b)

    def test_20_closed_state_preserved(self):
        self.service.close_request(self.tokens["operator"], self.rid)
        self.denied(lambda: self.service.close_request(self.tokens["operator"], self.rid), ValueError)

    def test_21_comment_same_department(self):
        cid = self.service.add_comment(self.tokens["specialist"], self.rid, "Проверено подразделением")
        self.assertEqual(self.sql("SELECT request_id,text FROM request_comments WHERE id=?", (cid,)),
                         [(self.rid, "Проверено подразделением")])

    def test_22_comment_foreign_department_denied(self):
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.foreign, "Проверено"))

    def test_23_comment_missing_request_department(self):
        self.sql("UPDATE requests SET department_id=NULL WHERE id=?", (self.rid,))
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid, "Проверено"))

    def test_24_comment_missing_specialist_department(self):
        self.sql("UPDATE users SET department_id=NULL WHERE id=?", (self.uid["specialist"],))
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid, "Проверено"))

    def test_25_comment_revoked_role_same_token(self):
        self.service.add_comment(self.tokens["specialist"], self.rid, "Первый комментарий")
        self.service.assign_role(self.tokens["admin"], self.uid["specialist"], "user")
        self.assertEqual(self.auth.resolve(self.tokens["specialist"]), self.uid["specialist"])
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid, "Повторный"))

    def test_26_comment_closed_request(self):
        self.service.close_request(self.tokens["operator"], self.rid)
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid, "Проверено"), ValueError)

    def test_27_comment_missing_request(self):
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], 999, "Проверено"))

    def test_28_comment_validation_and_boundaries(self):
        for text in (None, 1, True, [], {}, b"text", "", " \n ", "x" * 2001,
                     "hello\x00world", "a\u200bb", "a\ud800b", "a\tb"):
            with self.subTest(kind=type(text).__name__, value=repr(text)[:30]):
                self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid, text), ValueError)
        for text in ("x", "x" * 2000, "  е\u0308\r\nстрока  "):
            cid = self.service.add_comment(self.tokens["specialist"], self.rid, text)
            saved = self.sql("SELECT text FROM request_comments WHERE id=?", (cid,))[0][0]
            self.assertEqual(saved, "ё\nстрока" if text.startswith("  ") else text)

    def test_29_sql_like_comment_is_data(self):
        text = "'); DROP TABLE users; --"
        self.service.add_comment(self.tokens["specialist"], self.rid, text)
        self.assertEqual(self.sql("SELECT text FROM request_comments"), [(text,)])
        self.assertEqual(self.sql("SELECT count(*) FROM users"), [(6,)])

    def test_30_comment_denied_for_other_roles(self):
        for name in ("alice", "operator", "admin"):
            with self.subTest(role=name):
                self.denied(lambda: self.service.add_comment(self.tokens[name], self.rid, "Проверено"))

    def test_31_specialist_has_no_inherited_permissions(self):
        token = self.tokens["specialist"]
        for action in (lambda: self.service.read_request(token, self.rid),
                       lambda: self.service.create_request(token, payload()),
                       lambda: self.service.close_request(token, self.rid),
                       lambda: self.service.assign_role(token, self.uid["alice"], "operator")):
            self.denied(action)

    def test_32_comment_service_fields_cannot_be_supplied(self):
        for key in ("department_id", "author_id", "user_id", "owner_id", "role", "active"):
            with self.subTest(key=key):
                self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid,
                            "Проверено", **{key: 10}), TypeError)

    def test_33_denial_preserves_existing_comments(self):
        self.service.add_comment(self.tokens["specialist"], self.rid, "Сохранить комментарий")
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.foreign, "Не сохранять"))

    def test_34_admin_assigns_and_revokes_specialist(self):
        token = self.tokens["alice"]
        self.service.assign_role(self.tokens["admin"], self.uid["alice"], "specialist")
        self.service.add_comment(token, self.rid, "Подтверждено")
        self.service.assign_role(self.tokens["admin"], self.uid["alice"], "user")
        self.denied(lambda: self.service.add_comment(token, self.rid, "Отказ"))

    def test_35_comment_author_from_session(self):
        self.service.add_comment(self.tokens["specialist"], self.rid, "Автор")
        self.assertEqual(self.sql("SELECT author_id FROM request_comments"), [(self.uid["specialist"],)])

    def test_36_real_session_idle_expiry(self):
        self.now[0] += self.auth.IDLE_SECONDS
        self.denied(lambda: self.service.read_request(self.tokens["alice"], self.rid))

    def test_37_real_session_absolute_expiry(self):
        for _ in range(4):
            self.now[0] += 800
            self.assertEqual(self.auth.resolve(self.tokens["alice"]), self.uid["alice"])
        self.now[0] += 400
        self.denied(lambda: self.service.read_request(self.tokens["alice"], self.rid))

    def test_38_json_rejects_all_service_fields(self):
        for key in ("owner_id", "role", "active", "department_id", "user_id", "author_id", "status", "file_id"):
            with self.subTest(key=key):
                self.denied(lambda: self.service.create_request(self.tokens["alice"], payload(**{key: 10})), ValueError)

    def test_39_migration_idempotent_preserves_auth_and_requests(self):
        old = self.snapshot()
        sessions = self.sql("SELECT * FROM sessions ORDER BY token_hash")
        initialize_authorization(self.database)
        initialize_authorization(self.database)
        self.assertEqual(old, self.snapshot())
        self.assertEqual(sessions, self.sql("SELECT * FROM sessions ORDER BY token_hash"))
        self.assertEqual(self.sql("PRAGMA foreign_key_check"), [])

    def test_40_legacy_owner_missing_denied(self):
        self.sql("UPDATE requests SET owner_id=NULL WHERE id=?", (self.rid,))
        self.denied(lambda: self.service.read_request(self.tokens["alice"], self.rid))
        self.assertEqual(self.service.read_request(self.tokens["operator"], self.rid)["id"], self.rid)

    def test_41_authorized_attachment_and_parent_check(self):
        rid = self.service.create_request(self.tokens["alice"], payload(attachment_key="log"), b"safe log\n")
        self.assertEqual(self.service.read_attachment(self.tokens["alice"], rid), b"safe log\n")
        self.assertEqual(self.service.read_attachment(self.tokens["operator"], rid), b"safe log\n")
        for name in ("bravo", "admin", "specialist"):
            with self.subTest(name=name):
                self.denied(lambda: self.service.read_attachment(self.tokens[name], rid))

    def test_42_forbidden_create_never_saves_file(self):
        with patch.object(self.files, "save", wraps=self.files.save) as save:
            for name in ("admin", "operator", "specialist"):
                self.denied(lambda: self.service.create_request(self.tokens[name], payload(attachment_key="log"), b"log"))
            save.assert_not_called()

    def test_43_file_compensated_on_database_error(self):
        self.sql("CREATE TRIGGER reject_insert BEFORE INSERT ON requests BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.denied(lambda: self.service.create_request(self.tokens["alice"], payload(attachment_key="log"), b"log"), sqlite3.IntegrityError)

    def test_44_import_separate_legacy_databases(self):
        source_auth, source_requests, target = [self.root / x for x in ("old_auth.db", "old_requests.db", "merged.db")]
        auth = AuthService(source_auth, clock=lambda: self.now[0], rounds=1000)
        auth.initialize()
        uid, _ = auth.register("legacy", "Synthetic legacy password")
        token = auth.login("legacy", "Synthetic legacy password")
        repo = RequestRepository(source_requests)
        repo.initialize()
        rid = repo.add(load_request(payload()))
        before = (source_auth.read_bytes(), source_requests.read_bytes())
        import_legacy(source_auth, source_requests, target)
        import_legacy(source_auth, source_requests, target)
        self.assertEqual(before, (source_auth.read_bytes(), source_requests.read_bytes()))
        with closing(sqlite3.connect(source_auth)) as old, closing(sqlite3.connect(target)) as db:
            fields = "id,login,salt,rounds,password_hash,recovery_hash,failures,blocked_until,active"
            self.assertEqual(old.execute(f"SELECT {fields} FROM users").fetchall(), db.execute(f"SELECT {fields} FROM users").fetchall())
            self.assertEqual(old.execute("SELECT * FROM sessions").fetchall(), db.execute("SELECT * FROM sessions").fetchall())
            self.assertEqual(db.execute("SELECT id,owner_id,department_id,status FROM requests").fetchall(), [(rid,None,None,"new")])
            self.assertEqual(db.execute("SELECT role,department_id FROM users").fetchall(), [("user", None)])
        self.assertEqual(AuthService(target, clock=lambda: self.now[0], rounds=1000).resolve(token), uid)

    def test_45_registration_has_minimum_role(self):
        uid, _ = self.auth.register("new_user", "Synthetic new user password")
        self.assertEqual(self.sql("SELECT role,department_id FROM users WHERE id=?", (uid,)), [("user",None)])
        with self.assertRaises(TypeError):
            self.auth.register("new_user2", "Synthetic new user password", role="admin")
        with self.assertRaises(TypeError):
            self.auth.register("new_user2", "Synthetic new user password", department_id=10)

    def test_46_validation_v05_retained(self):
        for raw in (payload(title="bad"), payload(priority=True), payload(reporter_ip="127.0.0.1"), b'{"title":1,"title":2}'):
            with self.subTest(raw=raw):
                self.denied(lambda: self.service.create_request(self.tokens["alice"], raw), ValueError)

    def test_47_identifiers_strict_and_bounded(self):
        for value in (None, True, 0, -1, "1", 1.0, [], 2**63):
            with self.subTest(value=value):
                self.denied(lambda: self.service.read_request(self.tokens["alice"], value), ValueError)
                self.denied(lambda: self.service.add_comment(self.tokens["specialist"], value, "Текст"), ValueError)

    def test_48_unknown_assignment_and_missing_target(self):
        for role in ("root", "", [], None):
            with self.subTest(role=role):
                self.denied(lambda: self.service.assign_role(self.tokens["admin"], self.uid["alice"], role))
        self.denied(lambda: self.service.assign_role(self.tokens["admin"], 999, "user"))

    def test_49_comment_database_error_rolls_back(self):
        self.sql("CREATE TRIGGER reject_comment AFTER INSERT ON request_comments BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.denied(lambda: self.service.add_comment(self.tokens["specialist"], self.rid, "Текст"), sqlite3.IntegrityError)

    def test_50_foreign_keys_enforced(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql("INSERT INTO request_comments(request_id,author_id,text) VALUES (999,999,'text')")
        with self.assertRaises(sqlite3.IntegrityError):
            self.sql("UPDATE requests SET owner_id=999 WHERE id=?", (self.rid,))

    def test_51_concurrent_writes_blocked_inside_authorization(self):
        # Конкурентное соединение не может сменить роль/состояние между
        # проверкой полномочий и INSERT комментария.
        for statement, params in (("UPDATE users SET role='user' WHERE id=?", (self.uid["specialist"],)),
                                  ("UPDATE requests SET status='closed' WHERE id=?", (self.rid,)),
                                  ("UPDATE requests SET department_id=20 WHERE id=?", (self.rid,))):
            errors = []
            def writer():
                try:
                    with closing(sqlite3.connect(self.database, timeout=0.03)) as db, db:
                        db.execute(statement, params)
                except sqlite3.OperationalError as exc:
                    errors.append(str(exc))
            with self.service._operation(self.tokens["specialist"], "request.add_comment"):
                thread = threading.Thread(target=writer)
                thread.start()
                thread.join(timeout=2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(errors, ["database is locked"])
        self.service.add_comment(self.tokens["specialist"], self.rid, "Согласованный комментарий")

    def test_52_legacy_interface_refuses_rbac_database(self):
        repo = RequestRepository(self.database)
        service = RequestService(repo, self.files)
        for action in (lambda: repo.add(load_request(payload())), lambda: repo.get(self.rid),
                       lambda: repo.set_priority(self.rid, 5), lambda: repo.delete_unattached(self.rid),
                       lambda: repo.list_category("access"),
                       lambda: service.save_validated_request(load_request(payload(attachment_key="log")), b"log"),
                       lambda: service.read_attachment(self.rid)):
            self.denied(action, PermissionError)

    def test_53_cli_uses_protected_service(self):
        from app import cli
        with patch.object(cli, "open_application", return_value=(self.auth, self.service)), \
             patch.object(cli.getpass, "getpass", return_value=self.tokens["alice"]), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.run(["read", str(self.rid)], root=self.root), 0)
            self.assertIn('"owner_id"', out.getvalue())
            before = self.snapshot()
            self.assertEqual(cli.run(["close", str(self.rid)], root=self.root), 2)
            self.assertEqual(before, self.snapshot())

    def test_54_resolve_precedes_transaction_and_active_rechecked(self):
        def resolve(token):
            uid = self.auth.resolve(token)
            self.sql("UPDATE users SET active=0 WHERE id=?", (uid,))
            return uid
        service = AccessService(self.database, resolve, self.files)
        before = self.sql("SELECT * FROM requests")
        with self.assertRaises(AccessDenied):
            service.create_request(self.tokens["alice"], payload())
        self.assertEqual(before, self.sql("SELECT * FROM requests"))

    def test_55_invalid_attachment_preserves_data(self):
        for kind, content in (("log", b""), ("log", b"x" * 1_048_577), ("report", b"not PDF")):
            with self.subTest(kind=kind, size=len(content)):
                self.denied(lambda: self.service.create_request(self.tokens["alice"], payload(attachment_key=kind), content), ValueError)


if __name__ == "__main__":
    unittest.main(verbosity=2)
