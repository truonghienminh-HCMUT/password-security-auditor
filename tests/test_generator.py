import string
import unittest

from pwaudit.generator import SYMBOLS, generate_passphrase, generate_password, load_diceware


class TestPassword(unittest.TestCase):
    def test_length(self):
        for length in (8, 16, 64):
            self.assertEqual(len(generate_password(length)[0]), length)

    def test_has_every_class(self):
        for _ in range(200):
            pw, _ = generate_password(8)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(c in SYMBOLS for c in pw))

    def test_no_symbols(self):
        for _ in range(50):
            pw, _ = generate_password(16, use_symbols=False)
            self.assertTrue(pw.isalnum(), pw)

    def test_entropy(self):
        # 26 + 26 + 10 + 24 symbols = 86 characters; log2(86) ~ 6.43 bits each
        self.assertAlmostEqual(generate_password(16)[1], 102.82, places=1)
        self.assertAlmostEqual(generate_password(16, use_symbols=False)[1], 95.27, places=1)

    def test_not_repeated(self):
        self.assertEqual(len({generate_password(16)[0] for _ in range(100)}), 100)

    def test_too_short(self):
        with self.assertRaises(ValueError):
            generate_password(3)


class TestPassphrase(unittest.TestCase):
    def test_wordlist(self):
        words = load_diceware()
        self.assertEqual(len(words), 7776)
        self.assertEqual(len(set(words)), 7776)

    def test_word_count_and_separator(self):
        phrase, _ = generate_passphrase(5, separator=" ")
        words = phrase.split(" ")
        self.assertEqual(len(words), 5)
        self.assertTrue(all(w in load_diceware() for w in words))

    def test_entropy(self):
        # log2(7776) ~ 12.92 bits per word
        self.assertAlmostEqual(generate_passphrase(6)[1], 77.55, places=1)


if __name__ == "__main__":
    unittest.main()
