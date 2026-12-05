"""15 обязательных сценариев, вариант 15 и дополнительные проверки v0.7."""
from contextlib import closing
from pathlib import Path
import hashlib
import secrets
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from app.auth import AuthService

GOOD = "Длинная парольная фраза 2026!"
NEW = "Другая парольная фраза 2027!"


class TestAuthV07(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.clock = [1000.0]
        self.auth = AuthService(Path(temp.name) / "users.sqlite3",
                                clock=lambda: self.clock[0], rounds=1000)
        self.auth.initialize()
        self.uid, self.code = self.auth.register("student_15", GOOD)

    def rows(self, sql, params=()):
        with closing(self.auth._connect()) as conn, conn:
            return [tuple(row) for row in conn.execute(sql, params)]

    def state(self):
        return (self.rows("SELECT * FROM users ORDER BY id"),
                self.rows("SELECT * FROM sessions ORDER BY token_hash"))

    def user(self):
        with closing(self.auth._connect()) as conn, conn:
            return dict(conn.execute("SELECT * FROM users WHERE id=?",
                                     (self.uid,)).fetchone())

    def enter(self):
        token = self.auth.login("student_15", GOOD)
        self.assertIsNotNone(token)
        return token

    def block(self):
        for _ in range(5):
            self.assertIsNone(self.auth.login("student_15", "wrong"))

    def test_01_login(self):
        self.assertEqual(self.auth.resolve(self.enter()), self.uid)

    def test_02_wrong_password(self):
        self.assertIsNone(self.auth.login("student_15", "wrong"))
        self.assertEqual(self.user()["failures"], 1)
        self.assertEqual(self.rows("SELECT * FROM sessions"), [])

    def test_03_duplicate(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.auth.register("STUDENT_15", GOOD)

    def test_04_different_salts(self):
        self.auth.register("student_2", GOOD)
        rows = self.rows("SELECT salt, password_hash FROM users ORDER BY id")
        self.assertNotEqual(rows[0][0], rows[1][0])
        self.assertNotEqual(rows[0][1], rows[1][1])
        self.assertEqual(len(rows[0][0]), 16)
        self.assertEqual(len(rows[0][1]), 32)

    def test_05_no_plaintext(self):
        self.assertNotIn(GOOD.encode(), self.auth.database.read_bytes())
        self.assertEqual(self.user()["rounds"], 1000)

    def test_06_short_rejected(self):
        with self.assertRaises(ValueError):
            self.auth.register("student_2", "Short123")

    def test_07_spaces_are_significant(self):
        self.assertIsNone(self.auth.login("student_15", " " + GOOD))
        self.assertIsNone(self.auth.login("student_15", GOOD + " "))

    def test_08_unknown_user(self):
        self.assertIsNone(self.auth.login("absent_11", GOOD))

    def test_09_lockout(self):
        self.block()
        self.assertEqual(self.user()["blocked_until"], 1060.0)
        self.assertEqual(self.user()["failures"], 0)
        self.assertIsNone(self.auth.login("student_15", GOOD))

    def test_10_lockout_expires(self):
        self.block()
        self.clock[0] += 61
        self.enter()
        self.assertEqual(self.user()["blocked_until"], 0)

    def test_11_logout(self):
        token = self.enter()
        self.auth.logout(token)
        self.auth.logout(token)
        self.assertIsNone(self.auth.resolve(token))
        self.assertEqual(self.rows("SELECT * FROM sessions"), [])

    def test_12_idle_timeout(self):
        token = self.enter()
        self.clock[0] += 901
        self.assertIsNone(self.auth.resolve(token))
        self.assertEqual(self.rows("SELECT * FROM sessions"), [])

    def test_13_absolute_timeout(self):
        token = self.enter()
        for _ in range(4):
            self.clock[0] += 800
            self.assertEqual(self.auth.resolve(token), self.uid)
        self.clock[0] += 400
        self.assertIsNone(self.auth.resolve(token))

    def test_14_reset_revokes(self):
        token = self.enter()
        old_salt = self.user()["salt"]
        next_code = self.auth.reset_password("student_15", self.code, NEW)
        self.assertIsNotNone(next_code)
        self.assertNotEqual(next_code, self.code)
        self.assertNotEqual(old_salt, self.user()["salt"])
        self.assertIsNone(self.auth.resolve(token))
        self.assertIsNone(self.auth.reset_password("student_15", self.code, GOOD))
        self.assertIsNone(self.auth.login("student_15", GOOD))
        self.assertIsNotNone(self.auth.login("student_15", NEW))

    def test_15_invalid_recovery(self):
        before = self.state()
        self.assertIsNone(self.auth.reset_password("student_15", "bad", NEW))
        self.assertIsNone(self.auth.reset_password("student_15", secrets.token_urlsafe(32), NEW))
        self.assertEqual(before, self.state())
        self.enter()

    # Вариант 15: самостоятельные проверки инвариантов неизвестного пользователя.
    def test_16_unknown_known_password(self):
        before = self.state()
        self.assertIsNone(self.auth.login("missing_15", GOOD))
        self.assertEqual(before, self.state())

    def test_17_unknown_wrong_password(self):
        before = self.state()
        self.assertIsNone(self.auth.login("missing_15", "arbitrary wrong password"))
        self.assertEqual(before, self.state())

    def test_18_unknown_repeated_no_records(self):
        for _ in range(12):
            self.assertIsNone(self.auth.login("missing_15", GOOD))
        self.assertEqual(self.rows("SELECT COUNT(*) FROM users"), [(1,)])
        self.assertEqual(self.rows("SELECT COUNT(*) FROM sessions"), [(0,)])
        self.assertEqual(self.rows("SELECT id FROM users WHERE login=?", ("missing_15",)), [])

    def test_19_unknown_preserves_existing_state(self):
        token = self.enter()
        self.auth.login("student_15", "wrong")
        self.auth.register("blocked_15", GOOD)
        for _ in range(5):
            self.auth.login("blocked_15", "wrong")
        before = self.state()
        for _ in range(7):
            self.auth.login("missing_15", GOOD)
        self.assertEqual(before, self.state())
        self.assertEqual(self.auth.resolve(token), self.uid)

    def test_20_unknown_dummy_pbkdf2(self):
        with patch.object(self.auth, "_pbkdf2", wraps=self.auth._pbkdf2) as kdf:
            self.assertIsNone(self.auth.login("missing_15", GOOD))
        kdf.assert_called_once_with(GOOD.encode(), b"0" * 16, 1000)
        self.assertEqual(self.rows("SELECT COUNT(*) FROM sessions"), [(0,)])

    def test_21_production_rounds(self):
        auth = AuthService(self.auth.database, clock=lambda: self.clock[0])
        self.assertEqual(auth.rounds, 600_000)
        with patch.object(auth, "_pbkdf2", wraps=auth._pbkdf2) as kdf:
            uid, code = auth.register("production_15", GOOD)
            token = auth.login("production_15", GOOD)
            self.assertEqual(auth.resolve(token), uid)
            next_code = auth.reset_password("production_15", code, NEW)
            self.assertIsNotNone(next_code)
            self.assertIsNone(auth.resolve(token))
            self.assertIsNotNone(auth.login("production_15", NEW))
            self.assertIsNone(auth.login("absent_production", NEW))
        self.assertEqual(len(kdf.call_args_list), 5)
        self.assertTrue(all(call.args[2] == 600_000 for call in kdf.call_args_list))
        self.assertEqual(self.rows("SELECT rounds FROM users WHERE id=?", (uid,)), [(600_000,)])

    def test_22_hashes_only(self):
        token = self.enter()
        raw = self.auth.database.read_bytes()
        self.assertNotIn(token.encode(), raw)
        self.assertNotIn(self.code.encode(), raw)
        self.assertEqual(self.user()["recovery_hash"], hashlib.sha256(self.code.encode()).digest())
        self.assertEqual(self.rows("SELECT token_hash FROM sessions"),
                         [(hashlib.sha256(token.encode()).digest(),)])

    def test_23_reset_all_sessions_no_auto_login(self):
        tokens = [self.enter(), self.enter(), self.enter()]
        self.block()
        self.assertIsNotNone(self.auth.reset_password("student_15", self.code, NEW))
        self.assertEqual(self.rows("SELECT * FROM sessions"), [])
        self.assertEqual(self.user()["failures"], 0)
        self.assertEqual(self.user()["blocked_until"], 0)
        for token in tokens:
            self.assertIsNone(self.auth.resolve(token))

    def test_24_unicode_nfc(self):
        uid, _ = self.auth.register("unicode_15", "Caf\u00e9 very long passphrase")
        token = self.auth.login("unicode_15", "Cafe\u0301 very long passphrase")
        self.assertEqual(self.auth.resolve(token), uid)

    def test_25_password_length_boundaries(self):
        for size in (15, 128):
            with self.subTest(accepted=size):
                uid, _ = self.auth.register("size_" + str(size), "X" * size)
                self.assertEqual(self.auth.resolve(self.auth.login("size_" + str(size), "X" * size)), uid)
        for size in (0, 14, 129):
            with self.subTest(rejected=size), self.assertRaises(ValueError):
                self.auth.register("size_bad", "X" * size)
        self.assertEqual(AuthService._password("x"), b"x")
        self.assertIsNone(self.auth.login("student_15", "X" * 129))
        # При 128 корректных Unicode-символах UTF-8 занимает максимум 512 байтов.
        self.assertEqual(len(AuthService._password("\U0001f600" * 128, new=True)), 512)

    def test_26_weak_passwords(self):
        for password in sorted(AuthService.WEAK):
            with self.subTest(password_policy_case=password.upper()), self.assertRaises(ValueError):
                self.auth.register("weak_15", password.upper())

    def test_27_invalid_types(self):
        for value in (None, 1, True, b"abc", [], {}):
            with self.subTest(type=type(value).__name__):
                with self.assertRaises(ValueError):
                    self.auth.register(value, GOOD)
                with self.assertRaises(ValueError):
                    self.auth.register("valid_15", value)
                self.assertIsNone(self.auth.login(value, GOOD))
                self.assertIsNone(self.auth.login("student_15", value))
                self.assertIsNone(self.auth.resolve(value))
                self.auth.logout(value)
                self.assertIsNone(self.auth.reset_password(value, self.code, NEW))
                self.assertIsNone(self.auth.reset_password("student_15", value, NEW))
                self.assertIsNone(self.auth.reset_password("student_15", self.code, value))

    def test_28_lockout_exact_boundary(self):
        self.block()
        self.clock[0] = 1059.999
        self.assertIsNone(self.auth.login("student_15", GOOD))
        self.clock[0] = 1060.0
        self.enter()

    def test_29_idle_exact_boundary(self):
        token = self.enter()
        self.clock[0] = 1899.999
        self.assertEqual(self.auth.resolve(token), self.uid)
        self.clock[0] = 2799.999
        self.assertIsNone(self.auth.resolve(token))

    def test_30_absolute_exact_boundary(self):
        token = self.enter()
        for now in (1800, 2600, 3400, 4200, 4599.999):
            self.clock[0] = now
            self.assertEqual(self.auth.resolve(token), self.uid)
        self.clock[0] = 4600.0
        self.assertIsNone(self.auth.resolve(token))

    def test_31_unknown_recovery_no_mutation(self):
        self.enter()
        before = self.state()
        self.assertIsNone(self.auth.reset_password("missing_15", self.code, NEW))
        self.assertEqual(before, self.state())

    def test_32_invalid_login(self):
        before = self.state()
        for login in ("ab", "a" * 33, "1student", "student-15", " студент", "x' OR 1=1 --"):
            with self.subTest(login=login):
                self.assertIsNone(self.auth.login(login, GOOD))
                with self.assertRaises(ValueError):
                    self.auth.register(login, GOOD)
        self.assertEqual(before, self.state())
        self.assertEqual(AuthService._login("ABC"), "abc")
        self.assertEqual(AuthService._login("A" * 32), "a" * 32)

    def test_33_invalid_token(self):
        self.enter()
        before = self.state()
        for token in ("", "a" * 42, "a" * 44, "/" * 43, "я" * 43, "a" * 43 + "\n"):
            with self.subTest(length=len(token)):
                self.assertIsNone(self.auth.resolve(token))
                self.auth.logout(token)
        self.assertEqual(before, self.state())

    def test_34_inactive_user(self):
        token = self.enter()
        with closing(self.auth._connect()) as conn, conn:
            conn.execute("UPDATE users SET active=0 WHERE id=?", (self.uid,))
        self.assertIsNone(self.auth.login("student_15", GOOD))
        self.assertIsNone(self.auth.reset_password("student_15", self.code, NEW))
        self.assertIsNone(self.auth.resolve(token))
        self.assertEqual(self.rows("SELECT * FROM sessions"), [])

    def test_35_rounds_validation(self):
        for rounds in (True, 999, 2_000_001, 1000.0, None):
            with self.subTest(rounds=rounds), self.assertRaises(ValueError):
                AuthService(self.auth.database, rounds=rounds)
        self.assertEqual(AuthService(self.auth.database, rounds=2_000_000).rounds, 2_000_000)

    def test_36_reset_invalid_password(self):
        before = self.state()
        for value in ("short", "X" * 129, "PASSWORD123456789", "\ud800" * 15):
            self.assertIsNone(self.auth.reset_password("student_15", self.code, value))
        self.assertEqual(before, self.state())

    def test_37_password_case_and_spaces_preserved(self):
        value = "  Long CaseSensitive Password  "
        uid, _ = self.auth.register("spaces_15", value)
        self.assertEqual(self.auth.resolve(self.auth.login("spaces_15", value)), uid)
        self.assertIsNone(self.auth.login("spaces_15", value.strip()))
        self.assertIsNone(self.auth.login("spaces_15", value.lower()))

    def test_38_foreign_keys_cascade(self):
        self.enter()
        with closing(self.auth._connect()) as conn, conn:
            self.assertEqual(conn.execute("PRAGMA foreign_keys").fetchone()[0], 1)
            conn.execute("DELETE FROM users WHERE id=?", (self.uid,))
        self.assertEqual(self.rows("SELECT * FROM sessions"), [])

    def test_39_success_resets_failures_unique_tokens(self):
        self.auth.login("student_15", "wrong")
        first, second = self.enter(), self.enter()
        self.assertNotEqual(first, second)
        self.assertEqual(self.user()["failures"], 0)
        self.assertRegex(first, r"^[A-Za-z0-9_-]{43}$")

    def test_40_initialize_idempotent(self):
        self.enter()
        before = self.state()
        self.auth.initialize()
        self.assertEqual(before, self.state())


if __name__ == "__main__":
    unittest.main()
