"""Tests for breach.py. HIBP is mocked: no network, and the real cache is not touched."""

import hashlib
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from pwaudit import breach

PASSWORD = "Password123!"
SHA1 = hashlib.sha1(PASSWORD.encode()).hexdigest().upper()
PREFIX, SUFFIX = SHA1[:5], SHA1[5:]
ANSWER = f"0000000000000000000000000000000000A:5\r\n{SUFFIX}:1234\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0"


def fake_response(text):
    response = mock.Mock(text=text)
    response.raise_for_status = mock.Mock()
    return response


class TestBreach(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        patcher = mock.patch.object(breach, "CACHE_DIR", Path(self.tmp.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self.tmp.cleanup)

    def test_found(self):
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)) as get:
            self.assertEqual(breach.check_pwned(PASSWORD), 1234)
        url = get.call_args.args[0]
        self.assertTrue(url.endswith("/" + PREFIX))  # only the prefix is sent
        self.assertNotIn(SUFFIX, url)
        self.assertEqual(get.call_args.kwargs["headers"]["Add-Padding"], "true")

    def test_not_found(self):
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)):
            self.assertEqual(breach.check_pwned("something else entirely"), 0)

    def test_second_check_uses_cache(self):
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)) as get:
            breach.check_pwned(PASSWORD)
            self.assertEqual(breach.check_pwned(PASSWORD), 1234)
        self.assertEqual(get.call_count, 1)

    def test_cache_holds_no_password(self):
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)):
            breach.check_pwned(PASSWORD)
        files = list(Path(self.tmp.name).iterdir())
        self.assertEqual([f.name for f in files], [f"{PREFIX}.txt"])
        self.assertNotIn(PASSWORD, files[0].read_text())

    def test_expired_cache_is_refreshed(self):
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)) as get:
            breach.check_pwned(PASSWORD)
            cache_file = Path(self.tmp.name) / f"{PREFIX}.txt"
            old = time.time() - breach.CACHE_TTL_SECONDS - 60
            os.utime(cache_file, (old, old))
            breach.check_pwned(PASSWORD)
        self.assertEqual(get.call_count, 2)

    def test_no_cache(self):
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)) as get:
            breach.check_pwned(PASSWORD, use_cache=False)
            breach.check_pwned(PASSWORD, use_cache=False)
        self.assertEqual(get.call_count, 2)
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])

    def test_unexpected_answer_is_an_error_and_not_cached(self):
        # Any 200 answer that is not a list of hashes would be read as "not found":
        # a false all-clear, repeated for a week if it were cached. Made-up samples:
        for text in (
            "<html><body>Access denied by proxy</body></html>",  # a page from a proxy the machine trusts
            ANSWER[:20],  # a reply cut off in the middle of a hash
            "",  # an empty reply
        ):
            with (
                self.subTest(text=text),
                mock.patch("pwaudit.breach.requests.get", return_value=fake_response(text)),
                self.assertRaises(breach.UnexpectedAnswerError),
            ):
                breach.check_pwned(PASSWORD)
        self.assertEqual(list(Path(self.tmp.name).iterdir()), [])

    def test_damaged_cache_is_refreshed(self):
        cache_file = Path(self.tmp.name) / f"{PREFIX}.txt"
        cache_file.write_text("", encoding="utf-8")
        with mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)) as get:
            self.assertEqual(breach.check_pwned(PASSWORD), 1234)
        self.assertEqual(get.call_count, 1)
        self.assertEqual(cache_file.read_text(encoding="utf-8").splitlines(), ANSWER.splitlines())

    def test_unwritable_cache_still_checks(self):
        blocker = Path(self.tmp.name) / "a file, not a folder"
        blocker.write_text("", encoding="utf-8")
        with (
            mock.patch.object(breach, "CACHE_DIR", blocker / "hibp"),
            mock.patch("pwaudit.breach.requests.get", return_value=fake_response(ANSWER)),
        ):
            self.assertEqual(breach.check_pwned(PASSWORD), 1234)


if __name__ == "__main__":
    unittest.main()
