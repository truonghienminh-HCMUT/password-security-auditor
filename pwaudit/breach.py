"""Check passwords against Have I Been Pwned, with a local cache.

We only send the first 5 characters of the password's SHA-1 hash
(k-anonymity). HIBP sends back every hash suffix that starts with that
prefix, and we look for ours locally.

Answers are cached on disk by prefix, so checking again within
CACHE_TTL_SECONDS doesn't need the network. The cache only holds HIBP's
public answers, never a password or a full hash. The file names are the
prefixes, though, so they do show that some password with that hash prefix
was checked on this machine. Pass use_cache=False (--no-cache) if you don't
want to leave that trace.
"""

import contextlib
import hashlib
import re
import time
from pathlib import Path

import requests

API_URL = "https://api.pwnedpasswords.com/range/{prefix}"
CACHE_DIR = Path.home() / ".cache" / "password-security-auditor" / "hibp"
CACHE_TTL_SECONDS = 7 * 24 * 60 * 60  # new breaches don't show up often, so a week-old answer is fine

HEADERS = {
    # Ask HIBP to pad its answers to roughly the same size, so someone watching
    # the network can't guess the prefix from how big the reply is.
    "Add-Padding": "true",
    "User-Agent": "password-security-auditor",
}

# Each line of a real answer is the rest of the hash (35 characters), a colon and a count.
ANSWER_LINE = re.compile(r"[0-9A-F]{35}:[0-9]+")


class UnexpectedAnswerError(requests.RequestException):
    """Raised when the reply isn't a list of hashes, e.g. a proxy's error page or a cut-off reply."""


def _is_valid_answer(text: str) -> bool:
    # Anything else would look like "not found", and we'd wrongly say the password is safe.
    lines = text.splitlines()
    return bool(lines) and all(ANSWER_LINE.fullmatch(line) for line in lines)


def _read_cache(cache_file: Path) -> str | None:
    """Return the cached answer, or None if it's missing, too old or broken."""
    try:
        if time.time() - cache_file.stat().st_mtime >= CACHE_TTL_SECONDS:
            return None
        text = cache_file.read_text(encoding="utf-8")
    except OSError:
        return None
    return text if _is_valid_answer(text) else None


def _write_cache(cache_file: Path, text: str) -> None:
    # The cache is just a speed-up. If we can't write it (read-only home folder,
    # full disk, etc.) the check still works, so we ignore the error.
    with contextlib.suppress(OSError):
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tmp_file = cache_file.with_suffix(".tmp")
        tmp_file.write_text(text, encoding="utf-8", newline="")  # write HIBP's line endings unchanged
        tmp_file.replace(cache_file)  # atomic rename, so a crash can't leave half a file behind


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
