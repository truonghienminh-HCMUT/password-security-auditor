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

import hashlib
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


def fetch_range(prefix: str, use_cache: bool = True) -> str:
    """Return HIBP's answer for a 5-character hash prefix."""
    cache_file = CACHE_DIR / f"{prefix}.txt"

    if use_cache and cache_file.exists():
        age = time.time() - cache_file.stat().st_mtime
        if age < CACHE_TTL_SECONDS:
            return cache_file.read_text(encoding="utf-8")

    response = requests.get(API_URL.format(prefix=prefix), headers=HEADERS, timeout=10)
    response.raise_for_status()

    if use_cache:
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        cache_file.write_text(response.text, encoding="utf-8")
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
