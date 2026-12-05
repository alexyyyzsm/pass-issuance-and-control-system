"""Позитивные и негативные тесты лабораторной № 6; unittest совместим с pytest."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from contextlib import closing

from app.repositories.requests import RequestRepository
from app.security.safe_command import safe_argument
from app.services.request_service import RequestService
from app.storage.files import FileStore, FileValidationError, MAX_BYTES, PNG_SIGNATURE
from app.validation import ValidatedRequest, load_request


def make_request(kind: str | None = None) -> ValidatedRequest:
    import json

    payload = {
        "title": "Ошибка сетевого сервиса",
        "description": "На сервере обнаружены неполадки, требуется диагностика.",
        "category": "network",
        "priority": 3,
        "reporter_ip": "192.0.2.10",
    }
    if kind is not None:
        payload["attachment_key"] = kind
    return load_request(json.dumps(payload, ensure_ascii=False).encode("utf-8"))


class V06SecurityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.repo = RequestRepository(self.root / "data" / "test.sqlite3")
        self.repo.initialize()
        self.files = FileStore(self.root / "private" / "attachments")
        self.service = RequestService(self.repo, self.files)

    def tearDown(self):
        self.temp.cleanup()

    # Repository / SQL (tests 1–10)
    def test_01_add_and_get_request(self):
        req_id = self.repo.add(make_request())
        row = self.repo.get(req_id)
        self.assertEqual(row["title"], "Ошибка сетевого сервиса")
        self.assertIsNone(row["file_id"])

    def test_02_sql_like_payload_is_stored_as_data(self):
        req = ValidatedRequest("SQL ' OR 1=1 --", "На сервере обнаружены неполадки, требуется диагностика.", "network", 3, None, None)
        req_id = self.repo.add(req)
        self.assertEqual(self.repo.get(req_id)["title"], "SQL ' OR 1=1 --")
        self.assertEqual(len(self.repo.list_category("network")), 1)

    def test_03_priority_can_be_updated(self):
        req_id = self.repo.add(make_request())
        self.assertTrue(self.repo.set_priority(req_id, 5))
        self.assertEqual(self.repo.get(req_id)["priority"], 5)

    def test_04_missing_request_update_returns_false(self):
        self.assertFalse(self.repo.set_priority(999, 4))

    def test_05_unattached_request_can_be_deleted(self):
        req_id = self.repo.add(make_request())
        self.assertTrue(self.repo.delete_unattached(req_id))
        self.assertIsNone(self.repo.get(req_id))

    def test_06_invalid_request_id_rejected(self):
        for value in (0, -1, True, "1", 1.0):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.repo.get(value)

    def test_07_unknown_category_rejected(self):
        with self.assertRaises(ValueError):
            self.repo.list_category("network' OR 1=1 --")

    def test_08_unknown_sort_and_sql_fragment_rejected(self):
        for sort in ("DESC; DROP TABLE requests", "id", "newest --", None):
            with self.subTest(sort=sort), self.assertRaises(ValueError):
                self.repo.list_category("network", sort=sort)

    def test_09_limit_boundaries_and_bool_rejected(self):
        self.assertEqual(self.repo.list_category("network", limit=1), [])
        self.assertEqual(self.repo.list_category("network", limit=100), [])
        for limit in (0, 101, True, "10"):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                self.repo.list_category("network", limit=limit)

    def test_10_sqlite_check_constraints_reject_invalid_values(self):
        valid_title = "Заголовок заявки"
        valid_description = "На сервере обнаружены неполадки, требуется диагностика."
        invalid_rows = (
            ("x", valid_description, "network", 3),
            (valid_title, valid_description, "admin", 3),
            (valid_title, valid_description, "network", 6),
        )
        for row in invalid_rows:
            with self.subTest(row=row), closing(self.repo.connect()) as conn, conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(
                        "INSERT INTO requests (title, description, category, priority) VALUES (?, ?, ?, ?)",
                        row,
                    )
        self.assertEqual(self.repo.list_category("network"), [])

    def test_11_database_layer_rejects_forged_boolean_priority(self):
        forged = ValidatedRequest(
            "Заголовок заявки",
            "На сервере обнаружены неполадки, требуется диагностика.",
            "network", True, None, None,
        )
        with self.assertRaises(ValueError):
            self.repo.add(forged)

    def test_12_attachment_and_file_id_must_match(self):
        with self.assertRaises(ValueError):
            self.repo.add(make_request("log"), None)
        with self.assertRaises(ValueError):
            self.repo.add(make_request(), "a" * 32)
        with self.assertRaises(ValueError):
            self.repo.add(make_request("log"), "../" + "a" * 29)

    def test_13_attached_request_cannot_use_unattached_delete(self):
        req_id = self.service.save_validated_request(make_request("log"), b"log\n")
        with self.assertRaises(ValueError):
            self.repo.delete_unattached(req_id)

    # FileStore and variant 15: boundary sizes (tests 13–25)
    def test_14_one_byte_file_is_accepted(self):
        file_id = self.files.save("log", b"x")
        self.assertEqual(self.files.read(file_id, "log"), b"x")

    def test_15_zero_byte_file_is_rejected(self):
        with self.assertRaises(FileValidationError):
            self.files.save("log", b"")

    def test_16_exactly_one_mib_is_accepted_variant_15(self):
        data = b"a" * MAX_BYTES
        file_id = self.files.save("log", data)
        self.assertEqual(len(self.files.read(file_id, "log")), MAX_BYTES)

    def test_17_one_byte_over_one_mib_is_rejected_variant_15(self):
        with self.assertRaises(FileValidationError):
            self.files.save("log", b"a" * (MAX_BYTES + 1))

    def test_18_unknown_file_kind_rejected(self):
        with self.assertRaises(FileValidationError):
            self.files.save("exe", b"content")

    def test_19_invalid_utf8_log_rejected(self):
        with self.assertRaises(FileValidationError):
            self.files.save("log", b"\xff")

    def test_20_nul_and_forbidden_control_in_log_rejected(self):
        for data in (b"hello\x00world", b"hello\x01world"):
            with self.subTest(data=data), self.assertRaises(FileValidationError):
                self.files.save("log", data)

    def test_21_bad_pdf_signature_rejected(self):
        with self.assertRaises(FileValidationError):
            self.files.save("report", b"not a PDF")

    def test_22_pdf_signature_accepted(self):
        self.assertEqual(self.files.read(self.files.save("report", b"%PDF-1.7\n"), "report"), b"%PDF-1.7\n")

    def test_23_bad_png_signature_rejected(self):
        with self.assertRaises(FileValidationError):
            self.files.save("screenshot", b"not png")

    def test_24_png_signature_accepted(self):
        data = PNG_SIGNATURE + b"demo"
        self.assertEqual(self.files.read(self.files.save("screenshot", data), "screenshot"), data)

    def test_25_invalid_ids_and_path_traversal_rejected(self):
        for value in ("../secret", "..\\secret", "/etc/passwd", "C:\\Windows\\win.ini", "A" * 32, "a" * 31, None, 123):
            with self.subTest(value=value), self.assertRaises(FileValidationError):
                self.files.read(value)

    def test_26_collision_does_not_overwrite_existing_file(self):
        fixed_id = "a" * 32
        with patch("app.storage.files.secrets.token_hex", return_value=fixed_id):
            self.assertEqual(self.files.save("log", b"first"), fixed_id)
            with self.assertRaises(FileValidationError):
                self.files.save("log", b"second")
        self.assertEqual(self.files.read(fixed_id, "log"), b"first")

    def test_27_read_rejects_oversized_existing_object(self):
        file_id = self.files.save("log", b"small")
        (self.files.root / f"{file_id}.bin").write_bytes(b"z" * (MAX_BYTES + 1))
        with self.assertRaises(FileValidationError):
            self.files.read(file_id)

    def test_28_remove_rejects_invalid_id(self):
        with self.assertRaises(FileValidationError):
            self.files.remove("../secret")

    @unittest.skipIf(os.name == "nt", "Символические ссылки проверяются на POSIX-системах; O_NOFOLLOW не универсален в Windows")
    def test_29_symlink_is_not_read_as_stored_file(self):
        outside = self.root / "outside.txt"
        outside.write_bytes(b"secret")
        file_id = "b" * 32
        (self.files.root / f"{file_id}.bin").symlink_to(outside)
        with self.assertRaises(OSError):
            self.files.read(file_id)

    # Service / compensation (tests 29–32)
    def test_30_service_saves_request_and_attachment(self):
        req_id = self.service.save_validated_request(make_request("log"), b"INFO ready\n")
        row = self.repo.get(req_id)
        self.assertEqual(self.service.read_attachment(req_id), b"INFO ready\n")
        self.assertEqual(row["attachment_key"], "log")

    def test_31_service_saves_request_without_attachment(self):
        req_id = self.service.save_validated_request(make_request())
        self.assertIsNone(self.repo.get(req_id)["file_id"])

    def test_32_service_compensates_file_when_database_insert_fails(self):
        with patch.object(self.repo, "add", side_effect=sqlite3.IntegrityError("simulated DB error")):
            with self.assertRaises(sqlite3.IntegrityError):
                self.service.save_validated_request(make_request("log"), b"INFO failed\n")
        self.assertEqual(list(self.files.root.iterdir()), [])

    def test_33_attachment_content_required_and_unexpected_content_rejected(self):
        with self.assertRaises(ValueError):
            self.service.save_validated_request(make_request("log"))
        with self.assertRaises(ValueError):
            self.service.save_validated_request(make_request(), b"unexpected")

    # OS process argument safety
    def test_34_shell_metacharacters_are_one_plain_argument(self):
        value = "example; echo TEST"
        self.assertEqual(safe_argument(value), repr(value))

    def test_35_invalid_process_argument_rejected(self):
        for value in (None, 123, "x" * 201, "hello\x00world"):
            with self.subTest(value=type(value).__name__), self.assertRaises(ValueError):
                safe_argument(value)

    def test_36_process_timeout_must_be_bounded(self):
        with self.assertRaises(ValueError):
            safe_argument("hello", timeout=6)

    def test_37_file_size_limit_constant_is_one_mib(self):
        self.assertEqual(MAX_BYTES, 1_048_576)


if __name__ == "__main__":
    unittest.main()
