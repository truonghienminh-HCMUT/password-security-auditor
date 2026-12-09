"""Check passwords against Have I Been Pwned, with a local cache.

Only the first 5 characters of the password's SHA-1 hash are sent
(k-anonymity). HIBP answers with every hash suffix starting with that prefix,
and the match is done locally.

Each answer is cached on disk by prefix, so checking again within
CACHE_TTL_SECONDS needs no network. The cache holds only HIBP's public
answers, never a password or a full hash; but the file names (the prefixes)
do show that some password starting with that hash was checked on this
machine. Use use_cache=False (--no-cache) to leave no trace.
"""

import contextlib
import hashlib
import re
import time
from pathlib import Path

import requests

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
CACHE_DIR = Path.home() / ".cache" / "password-security-auditor" / "hibp"
CACHE_TTL_SECONDS = 7 * 24 * 60 * 60  # breaches are added rarely; a week is fresh enough

HEADERS = {
    # Pads every answer to a similar size, so someone watching the network
    # cannot tell from the size which prefix was asked for.
    "Add-Padding": "true",
    "User-Agent": "password-security-auditor",
}

# Every line of a real answer: the other 35 characters of a hash, and a count.
ANSWER_LINE = re.compile(r"[0-9A-F]{35}:[0-9]+")


class UnexpectedAnswerError(requests.RequestException):
    """The server answered, but not with a list of hashes (a proxy's page, a cut-off reply...)."""


def _is_valid_answer(text: str) -> bool:
    # Anything else would be read as "not found": a false all-clear.
    lines = text.splitlines()
    return bool(lines) and all(ANSWER_LINE.fullmatch(line) for line in lines)


def _read_cache(cache_file: Path) -> str | None:
    """The cached answer, or None if there is none, it is too old or it is damaged."""
    try:
        if time.time() - cache_file.stat().st_mtime >= CACHE_TTL_SECONDS:
            return None
        text = cache_file.read_text(encoding="utf-8")
    except OSError:
        return None
    return text if _is_valid_answer(text) else None


def _write_cache(cache_file: Path, text: str) -> None:
    # The cache only saves time: if it cannot be written (read-only home
    # folder, full disk...), the check still works, so the error is ignored.
    with contextlib.suppress(OSError):
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp_file = cache_file.with_suffix(".tmp")
        tmp_file.write_text(text, encoding="utf-8", newline="")  # keep HIBP's line endings as sent
        tmp_file.replace(cache_file)  # all at once, so a crash never leaves half an answer


def fetch_range(prefix: str, use_cache: bool = True) -> str:
    """Return HIBP's answer for a 5-character hash prefix."""
    cache_file = CACHE_DIR / f"{prefix}.txt"

    if use_cache and (cached := _read_cache(cache_file)) is not None:
        return cached

    response = requests.get(API_URL.format(prefix=prefix), headers=HEADERS, timeout=10)
    response.raise_for_status()
    if not _is_valid_answer(response.text):
        raise UnexpectedAnswerError("the answer is not a list of hashes (a proxy, or a cut-off reply?)")

    if use_cache:
        _write_cache(cache_file, response.text)
    return response.text


def check_pwned(password: str, use_cache: bool = True) -> int:
    """Return how many times the password appears in known breaches (0 if never)."""
    sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1_hash[:5], sha1_hash[5:]

    for line in fetch_range(prefix, use_cache).splitlines():
        returned_suffix, _, count = line.partition(":")
        if returned_suffix == suffix:
            return int(count)  # padding lines have a count of 0
    return 0
