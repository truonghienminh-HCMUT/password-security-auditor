"""Tests for strength.py. The breach check is mocked."""

import unittest
from unittest import mock

import requests

from pwaudit.strength import audit, calc_entropy, rate


class TestEntropy(unittest.TestCase):
    def test_pool_sizes(self):
        self.assertEqual(calc_entropy(""), 0.0)
        self.assertEqual(calc_entropy("abc"), 14.1)  # 3 * log2(26)
        self.assertEqual(calc_entropy("Password123!"), 78.66)  # 12 * log2(94)

    def test_rating_thresholds(self):
        cases = [(0, "WEAK"), (35.9, "WEAK"), (36, "AVERAGE"), (60, "STRONG"), (80, "VERY STRONG")]
        for entropy, expected in cases:
            self.assertEqual(rate(entropy), expected, entropy)


class TestAudit(unittest.TestCase):
    def test_offline(self):
        result = audit("Password123!", check_breach=False)
        self.assertEqual(result["rating"], "WEAK")
        self.assertEqual(result["breach"], {"checked": False, "count": None, "error": None})

    def test_suggestions(self):
        result = audit("Minh01012006", check_breach=False)
        self.assertEqual(
            result["suggestions"],
            [
                "Avoid common passwords, words and names; leetspeak (p@ssw0rd) does not help.",
                "Avoid dates and years, especially birthdays.",
                "Add a special character, such as !, @, #, $ or %.",
            ],
        )

    def test_breached_password_is_weak(self):
        with mock.patch("pwaudit.strength.check_pwned", return_value=50):
            result = audit("x7#Kq9!mZ2&v")
        self.assertEqual(result["rating"], "WEAK")
        self.assertEqual(result["breach"], {"checked": True, "count": 50, "error": None})

    def test_clean_random_password(self):
        with mock.patch("pwaudit.strength.check_pwned", return_value=0):
            result = audit("x7#Kq9!mZ2&v")
        self.assertEqual(result["rating"], "STRONG")
        self.assertEqual(result["patterns"], [])
        self.assertEqual(result["suggestions"], [])

    def test_network_error(self):
        with mock.patch("pwaudit.strength.check_pwned", side_effect=requests.ConnectionError("down")):
            result = audit("x7#Kq9!mZ2&v")
        self.assertEqual(result["breach"], {"checked": False, "count": None, "error": "down"})
        self.assertEqual(result["rating"], "STRONG")


if __name__ == "__main__":
    unittest.main()
