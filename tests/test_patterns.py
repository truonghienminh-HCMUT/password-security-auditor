"""Tests for patterns.py."""

import unittest
from itertools import pairwise

from pwaudit.patterns import (
    analyze,
    find_dates,
    find_dictionary,
    find_keyboard_walks,
    find_repeats,
    find_sequences,
)
from pwaudit.strength import calc_entropy


def run(password):
    raw = calc_entropy(password)
    entropy, used = analyze(password, raw / len(password))
    return raw, entropy, used


def kinds(password):
    return [m.kind for m in run(password)[2]]


def tokens(matches):
    return [m.token for m in matches]


class TestDictionary(unittest.TestCase):
    def test_plain_word(self):
        self.assertIn("password", tokens(find_dictionary("password")))

    def test_capitalized(self):
        self.assertIn("Password", tokens(find_dictionary("Password123!")))

    def test_leetspeak(self):
        self.assertIn("p@ssw0rd", tokens(find_dictionary("p@ssw0rd")))

    def test_capital_costs_more(self):
        plain = find_dictionary("password")[0].bits
        capital = find_dictionary("Password")[0].bits
        self.assertGreater(capital, plain)

    def test_custom_wordlist(self):
        matches = find_dictionary("xxhelloxx", ranks={"hello": 1})
        self.assertEqual(tokens(matches), ["hello"])

    def test_vietnamese(self):
        self.assertIn("anhyeuem", tokens(find_dictionary("anhyeuem2006")))

    def test_detail_hides_the_word_and_its_rank(self):
        # With "#2" you could just open the wordlist and read line 2.
        match = find_dictionary("p@ssw0rd", ranks={"password": 2})[0]
        self.assertEqual(match.detail, "among the 100 most common passwords, in leetspeak")
        self.assertEqual(
            find_dictionary("hello", ranks={"hello": 5000})[0].detail, "a common password, word or name"
        )


class TestRepeats(unittest.TestCase):
    def test_single_char(self):
        self.assertEqual(tokens(find_repeats("aaaa", 4.7)), ["aaaa"])

    def test_block(self):
        self.assertEqual(tokens(find_repeats("abcabcabc", 4.7)), ["abcabcabc"])

    def test_detail_hides_the_block(self):
        detail = find_repeats("xyzxyzxyz", 4.7)[0].detail
        self.assertEqual(detail, "a 3-character block repeated 3 times")

    def test_greedy_beats_lazy(self):
        self.assertEqual(tokens(find_repeats("aabaab", 4.7)), ["aabaab"])

    def test_two_chars_ignored(self):
        self.assertEqual(find_repeats("xaay", 4.7), [])


class TestSequences(unittest.TestCase):
    def test_letters(self):
        self.assertEqual(tokens(find_sequences("xxabcdefxx")), ["abcdef"])

    def test_digits_descending(self):
        self.assertEqual(tokens(find_sequences("9876")), ["9876"])

    def test_does_not_cross_classes(self):
        # "9" and ":" are next to each other in ASCII but ":" is not a digit
        self.assertEqual(find_sequences("78:"), [])

    def test_too_short(self):
        self.assertEqual(find_sequences("ab"), [])


class TestKeyboard(unittest.TestCase):
    def test_row(self):
        self.assertIn("qwerty", tokens(find_keyboard_walks("qwerty")))

    def test_backwards(self):
        self.assertIn("ytrewq", tokens(find_keyboard_walks("ytrewq")))

    def test_column(self):
        self.assertIn("1qaz2wsx", tokens(find_keyboard_walks("1qaz2wsx")))

    def test_uppercase(self):
        self.assertIn("ASDF", tokens(find_keyboard_walks("ASDF")))


class TestDates(unittest.TestCase):
    def test_year(self):
        self.assertIn("2006", tokens(find_dates("minh2006")))

    def test_year_out_of_range(self):
        self.assertNotIn("1234", tokens(find_dates("1234")))

    def test_ddmmyyyy(self):
        self.assertIn("01012006", tokens(find_dates("01012006")))

    def test_yyyymmdd(self):
        self.assertIn("20061231", tokens(find_dates("20061231")))

    def test_invalid_date(self):
        self.assertNotIn("99992006", tokens(find_dates("99992006")))

    def test_separated(self):
        self.assertIn("01/01/2006", tokens(find_dates("01/01/2006")))


class TestAnalyze(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(analyze("", 6.0), (0.0, []))

    def test_common_password_is_weak(self):
        raw, entropy, _ = run("Password123!")
        self.assertGreater(raw, 70)  # the raw formula is fooled
        self.assertLess(entropy, 36)  # the pattern check is not

    def test_repeat_is_weak(self):
        self.assertLess(run("aaaaaaaaaaaaaaaa")[1], 20)

    def test_full_date_is_one_pattern(self):
        self.assertEqual([m.token for m in run("Minh01012006")[2]], ["Minh", "01012006"])

    def test_random_password_unchanged(self):
        raw, entropy, used = run("x7#Kq9!mZ2&v")
        self.assertEqual(used, [])
        self.assertEqual(entropy, raw)

    def test_never_above_raw(self):
        for pw in [
            "Password123!",
            "qwerty",
            "a",
            "Tr0ub4dor&3",
            "zzzzzz",
            "x7#Kq9!mZ2&v",
            "correct-horse-battery-staple",
            "anhyeuem2006",
            "mậtkhẩu",
        ]:
            raw, entropy, _ = run(pw)
            self.assertLessEqual(entropy, raw, pw)

    def test_patterns_do_not_overlap(self):
        used = run("Password123!qwerty2006")[2]
        for a, b in pairwise(used):
            self.assertLessEqual(a.end, b.start)

    def test_finds_each_kind(self):
        self.assertIn("keyboard", kinds("qwertyuiop"))
        self.assertIn("sequence", kinds("xyz9876543210"))
        self.assertIn("repeat", kinds("zzzzzzzz"))
        self.assertIn("date", kinds("x01012006"))
        self.assertIn("dictionary", kinds("dragon"))


if __name__ == "__main__":
    unittest.main()
