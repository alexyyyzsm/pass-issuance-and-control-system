import json
import unittest

from app.validation import MAX_REQUEST_BYTES, ValidationError, load_request

def payload():
    return {
        "title": "Заявка на пропуск",
        "description": "Необходимо оформить пропуск для посещения объекта.",
        "category": "access",
        "priority": 3,
        "reporter_ip": "192.0.2.10",
        "attachment_key": "log",
    }

def encoded(value):
    return json.dumps(value, ensure_ascii=False).encode("utf-8")

class RequestValidationTests(unittest.TestCase):
    def test_valid_request(self):
        result = load_request(encoded(payload()))
        self.assertEqual(result.category, "access")
        self.assertEqual(result.priority, 3)

    def test_optional_fields_can_be_missing(self):
        value = payload()
        value.pop("reporter_ip")
        value.pop("attachment_key")
        result = load_request(encoded(value))
        self.assertIsNone(result.reporter_ip)
        self.assertIsNone(result.attachment_key)

    def test_missing_required_field_rejected(self):
        value = payload()
        value.pop("category")
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_unknown_field_rejected(self):
        value = payload()
        value["is_admin"] = True
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_short_title_rejected(self):
        value = payload()
        value["title"] = "Нет"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_long_description_rejected(self):
        value = payload()
        value["description"] = "x" * 2001
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_unknown_category_rejected(self):
        value = payload()
        value["category"] = "administrator"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_priority_out_of_range_rejected(self):
        value = payload()
        value["priority"] = 999
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_priority_bool_rejected(self):
        value = payload()
        value["priority"] = True
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_priority_string_rejected(self):
        value = payload()
        value["priority"] = "3"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_invalid_ip_rejected(self):
        value = payload()
        value["reporter_ip"] = "999.1.1.1"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_duplicate_json_keys_rejected(self):
        raw = b'{"title":"first","title":"second"}'
        with self.assertRaises(ValidationError):
            load_request(raw)

    def test_nan_rejected(self):
        with self.assertRaises(ValidationError):
            load_request(b'{"priority":NaN}')

    def test_invalid_json_rejected(self):
        with self.assertRaises(ValidationError):
            load_request(b"{")

    def test_oversized_request_rejected(self):
        with self.assertRaises(ValidationError):
            load_request(b" " * (MAX_REQUEST_BYTES + 1))

    def test_control_character_rejected(self):
        value = payload()
        value["title"] = "Заявка\x00на пропуск"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_ipv6_normalized(self):
        value = payload()
        value["reporter_ip"] = "2001:db8::1"
        self.assertEqual(load_request(encoded(value)).reporter_ip, "2001:db8::1")

    def test_unicode_nfc_normalized(self):
        value = payload()
        value["title"] = "Пропуск Cafe\u0301"
        self.assertEqual(load_request(encoded(value)).title, "Пропуск Café")

    def test_html_like_text_is_data(self):
        value = payload()
        value["description"] = "<script>alert('x')</script> Текст описания заявки"
        self.assertIn("<script>", load_request(encoded(value)).description)

    # Индивидуальный вариант 15: запрет специальных сетевых диапазонов.
    def test_denied_loopback_ipv4_rejected(self):
        value = payload()
        value["reporter_ip"] = "127.0.0.1"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_denied_link_local_ipv4_rejected(self):
        value = payload()
        value["reporter_ip"] = "169.254.1.10"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

    def test_denied_loopback_ipv6_rejected(self):
        value = payload()
        value["reporter_ip"] = "::1"
        with self.assertRaises(ValidationError):
            load_request(encoded(value))

if __name__ == "__main__":
    unittest.main()
