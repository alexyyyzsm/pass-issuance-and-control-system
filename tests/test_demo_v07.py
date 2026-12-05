"""Проверки безопасной учебной выдачи резервного кода."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
import demo_v07

class TestRecoveryDemo(unittest.TestCase):
    def test_recovery_without_secret_output(self):
        output = io.StringIO()
        with redirect_stdout(output), patch.object(demo_v07, 'show_recovery_code') as dialog:
            self.assertEqual(demo_v07.recovery_demo(), 0)
        dialog.assert_not_called()
        self.assertIn('old code rejected', output.getvalue())
        self.assertNotRegex(output.getvalue(), r'[A-Za-z0-9_-]{43}')

    def test_one_time_local_delivery(self):
        output = io.StringIO()
        with redirect_stdout(output), patch.object(demo_v07.sys.stdin, 'isatty', return_value=True), patch.object(output, 'isatty', return_value=True), patch.object(demo_v07, 'show_recovery_code') as dialog:
            self.assertEqual(demo_v07.recovery_demo(reveal=True), 0)
        dialog.assert_called_once()
        self.assertRegex(dialog.call_args.args[0], r'^[A-Za-z0-9_-]{43}$')
        self.assertNotIn(dialog.call_args.args[0], output.getvalue())

    def test_redirected_delivery_rejected(self):
        with patch.object(demo_v07.sys.stdin, 'isatty', return_value=False), patch.object(demo_v07, 'show_recovery_code') as dialog:
            with self.assertRaises(ValueError):
                demo_v07.recovery_demo(reveal=True)
        dialog.assert_not_called()
