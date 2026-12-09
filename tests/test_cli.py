"""Tests for the command line. The breach check is never run (--offline)."""

import contextlib
import io
import json
import subprocess
import sys
import unittest
from unittest import mock

from pwaudit.cli import MAX_PASSWORD_LENGTH, main


def run_cli(argv, stdin=""):
    """Run main() in this process and return (exit code, printed output)."""
    out = io.StringIO()
    with mock.patch("sys.stdin", io.StringIO(stdin)), contextlib.redirect_stdout(out):
        code = main(argv)
    return code, out.getvalue()


class TestCheck(unittest.TestCase):
    def test_json_from_stdin(self):
        code, out = run_cli(["check", "--stdin", "--offline", "--json"], stdin="Password123!\n")
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result["rating"], "WEAK")
        self.assertEqual([p["kind"] for p in result["patterns"]], ["dictionary", "sequence"])

    def test_check_is_the_default_command(self):
        code, out = run_cli(["--stdin", "--offline"], stdin="Password123!\n")
        self.assertEqual(code, 0)
        self.assertIn("Rating: WEAK", out)
        self.assertIn("Breach check skipped", out)

    def test_empty_password(self):
        with contextlib.redirect_stderr(io.StringIO()):
            code, _ = run_cli(["--stdin", "--offline"], stdin="\n")
        self.assertEqual(code, 1)

    def test_too_long_password(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code, _ = run_cli(["--stdin", "--offline"], stdin="a" * (MAX_PASSWORD_LENGTH + 1) + "\n")
        self.assertEqual(code, 1)
        self.assertIn("too long", err.getvalue())

    def test_longest_password_is_accepted(self):
        code, _ = run_cli(["--stdin", "--offline", "--json"], stdin="a" * MAX_PASSWORD_LENGTH + "\n")
        self.assertEqual(code, 0)

    def test_end_of_input_at_the_prompt(self):
        with (
            mock.patch("getpass.getpass", side_effect=EOFError),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            code, _ = run_cli(["--offline", "--json"])
        self.assertEqual(code, 1)

    def test_unicode_through_a_real_pipe(self):
        # Runs the real program: a piped password must be read as UTF-8,
        # not the Windows code page, or the wrong hash would be checked.
        proc = subprocess.run(
            [sys.executable, "-m", "pwaudit", "--stdin", "--offline", "--json"],
            input="mậtkhẩu\n".encode(),
            capture_output=True,
            check=True,
        )
        self.assertEqual(json.loads(proc.stdout.decode("utf-8"))["length"], 7)


class TestGenerate(unittest.TestCase):
    def test_password(self):
        code, out = run_cli(["generate", "--length", "20", "--count", "3", "--json"])
        result = json.loads(out)
        self.assertEqual(len(result["passwords"]), 3)
        self.assertTrue(all(len(pw) == 20 for pw in result["passwords"]))

    def test_default_length(self):
        _, out = run_cli(["generate"])
        self.assertEqual(len(out.splitlines()[0].removeprefix("Password: ")), 16)

    def test_passphrase(self):
        code, out = run_cli(["generate", "--words", "6", "--separator", "_"])
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines()[0].count("_"), 5)

    def test_invalid_length(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            run_cli(["generate", "--length", "4"])

    def test_length_and_words_together(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            run_cli(["generate", "--length", "16", "--words", "6"])


if __name__ == "__main__":
    unittest.main()
