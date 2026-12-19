"""Unit tests for PassGuard using only sample passwords."""

import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch
import sys

import passguard


class TestPassGuardRules(unittest.TestCase):
    def test_check_length(self) -> None:
        self.assertEqual(passguard.check_length(""), 0)
        self.assertEqual(passguard.check_length("abc123"), 0)
        self.assertEqual(passguard.check_length("abcd1234"), 1)
        self.assertEqual(passguard.check_length("abcdefghijk"), 1)
        self.assertEqual(passguard.check_length("abcdefghijkl"), 2)

    def test_character_checks(self) -> None:
        self.assertEqual(passguard.check_lowercase("abc"), 1)
        self.assertEqual(passguard.check_lowercase("ABC123!"), 0)

        self.assertEqual(passguard.check_uppercase("Abc"), 1)
        self.assertEqual(passguard.check_uppercase("abc123!"), 0)

        self.assertEqual(passguard.check_digits("abc1"), 1)
        self.assertEqual(passguard.check_digits("abcXYZ!"), 0)

        self.assertEqual(passguard.check_symbols("abc!"), 1)
        self.assertEqual(passguard.check_symbols("abcXYZ123"), 0)
        self.assertEqual(passguard.check_symbols("abc def"), 0)

    def test_weak_sample_abc123(self) -> None:
        result = passguard.evaluate_password("abc123")
        self.assertEqual(result["rating"], "Weak")
        self.assertTrue(result["is_common"])
        tips = result["tips"]
        self.assertIn("Avoid common passwords; choose something unique and unpredictable.", tips)
        self.assertIn("Use at least 8 characters (12 or more is recommended).", tips)
        self.assertIn("Add at least one uppercase letter (A-Z).", tips)
        self.assertIn("Add at least one symbol (e.g. !, @, #, $, %).", tips)

    def test_common_password_override(self) -> None:
        result = passguard.evaluate_password("P@ssw0rd")
        self.assertEqual(result["rating"], "Weak")
        self.assertTrue(result["is_common"])

    def test_medium_sample(self) -> None:
        result = passguard.evaluate_password("Summer2026")
        self.assertEqual(result["rating"], "Medium")
        self.assertEqual(result["score"], 4)
        self.assertFalse(result["is_common"])

    def test_strong_sample(self) -> None:
        result = passguard.evaluate_password("S3cur3!Pass#2026")
        self.assertEqual(result["rating"], "Strong")
        self.assertEqual(result["score"], 6)
        self.assertFalse(result["is_common"])
        self.assertEqual(result["tips"], [])

    def test_password_checklist_matches_scoring_rules(self) -> None:
        checks = passguard.get_password_checks("Abcdef12")
        self.assertEqual(
            checks,
            [
                ("At least 8 characters", True),
                ("12+ characters (bonus point)", False),
                ("Lowercase letter", True),
                ("Uppercase letter", True),
                ("Number", True),
                ("Symbol", False),
            ],
        )
        self.assertTrue(passguard.get_password_checks("Abcdefgh12!x")[1][1])

    def test_main_uses_getpass_and_never_prints_password(self) -> None:
        sample = "Un1que!Sample#2026"
        buffer = io.StringIO()
        with patch("passguard.getpass.getpass", return_value=sample) as mock_getpass:
            with redirect_stdout(buffer):
                passguard.main()
        mock_getpass.assert_called_once()
        output = buffer.getvalue()
        self.assertNotIn(sample, output)
        self.assertIn("Strength: Strong (Score: 6/6)", output)

    def test_main_launches_gui_when_requested(self) -> None:
        with patch.object(sys, "argv", ["passguard.py", "--gui"]):
            with patch("passguard.launch_gui") as mock_launch:
                passguard.main()
        mock_launch.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
