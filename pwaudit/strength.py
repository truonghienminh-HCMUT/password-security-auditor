"""Audit a password: entropy, rating, suggestions and breach check."""

import math
import re

import requests

from .breach import check_pwned
from .patterns import PATTERN_ADVICE, Match, analyze

MIN_LENGTH = 12

# (regex, number of characters in the class, suggestion if it's missing),
# listed in the order the suggestions should appear.
CHARACTER_CLASSES = [
    (r"[A-Z]", 26, "Add an uppercase letter (A-Z)."),
    (r"[a-z]", 26, "Add a lowercase letter (a-z)."),
    (r"[0-9]", 10, "Add a digit (0-9)."),
    (r"[^a-zA-Z0-9]", 32, "Add a special character, such as !, @, #, $ or %."),
]

# Lowest entropy (in bits) for each rating, strongest first.
RATINGS = [(80, "VERY STRONG"), (60, "STRONG"), (36, "AVERAGE"), (0, "WEAK")]


def calc_entropy(password: str) -> float:
    """Entropy if every character were picked at random: length * log2(pool size)."""
    if not password:
        return 0.0
    pool_size = sum(size for regex, size, _ in CHARACTER_CLASSES if re.search(regex, password))
    return round(len(password) * math.log2(pool_size), 2)


def rate(entropy: float) -> str:
    return next(name for minimum, name in RATINGS if entropy >= minimum)


def suggest(password: str, patterns: list[Match]) -> list[str]:
    suggestions = [PATTERN_ADVICE[kind] for kind in dict.fromkeys(m.kind for m in patterns)]
    if len(password) < MIN_LENGTH:
        suggestions.append(f"Too short: use at least {MIN_LENGTH} characters (longer is better).")
    suggestions += [advice for regex, _, advice in CHARACTER_CLASSES if not re.search(regex, password)]
    return suggestions


def audit(password: str, check_breach: bool = True, use_cache: bool = True) -> dict:
    """Run every check on a non-empty password and return the results as a dict."""
    raw_entropy = calc_entropy(password)
    entropy, patterns = analyze(password, raw_entropy / len(password))

    breach = {"checked": False, "count": None, "error": None}
    if check_breach:
        try:
            breach.update(checked=True, count=check_pwned(password, use_cache))
        except requests.RequestException as e:
            breach["error"] = str(e)

    return {
        "length": len(password),
        "entropy_if_random": raw_entropy,
        "entropy": entropy,
        # A leaked password is already in every attacker's wordlist, so its entropy doesn't matter.
        "rating": "WEAK" if breach["count"] else rate(entropy),
        # Only say where each pattern is, not what it is. The report might be read
        # over someone's shoulder, saved to a file or left in the terminal scrollback.
        "patterns": [{"kind": m.kind, "start": m.start, "end": m.end, "detail": m.detail} for m in patterns],
        "suggestions": suggest(password, patterns),
        "breach": breach,
    }
