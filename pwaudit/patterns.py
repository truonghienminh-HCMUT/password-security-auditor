"""Detect common password patterns and estimate a more realistic entropy.

The raw entropy formula (length * log2(pool size)) assumes every character was
picked at random. Real passwords are built from words, dates, keyboard walks
and repeats, and attackers try those first. This module finds such patterns
and charges each one only the bits an attacker needs to guess it, instead of
the full bits of its characters.

Pattern costs are rough estimates, in the spirit of Dropbox's zxcvbn.
"""

import math
import re
import string
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

WORDLIST_PATH = Path(__file__).parent / "data" / "common_passwords.txt"

MIN_WORD_LEN = 3  # shorter "words" would match almost anything
MIN_WALK_LEN = 4  # "qwe" or "asd" alone are too common to flag
MIN_SEQUENCE_LEN = 3
MIN_REPEAT_LEN = 3

# The attacker also has to guess which patterns the password is made of,
# so each pattern used costs a little extra. This also prefers one long
# pattern ("01012006") over several short ones ("0101" + "2006").
PATTERN_OVERHEAD_BITS = 1

PATTERN_ADVICE = {
    "dictionary": "Avoid common passwords, words and names; leetspeak (p@ssw0rd) does not help.",
    "repeat": "Avoid repeated characters or blocks, such as 'aaa' or 'abcabc'.",
    "sequence": "Avoid sequences, such as 'abc', '123' or '987'.",
    "keyboard": "Avoid keyboard patterns, such as 'qwerty', 'asdf' or '1qaz2wsx'.",
    "date": "Avoid dates and years, especially birthdays.",
}


@dataclass
class Match:
    kind: str  # a key of PATTERN_ADVICE
    token: str  # the matched part of the password
    start: int  # index of the first character
    end: int  # index just after the last character
    bits: float  # estimated bits an attacker needs to guess this part
    detail: str = ""


def _capitalization_bits(token: str) -> float:
    if token == token.lower():
        return 0
    if token[0].isupper() and token[1:] == token[1:].lower():
        return 1  # "Password": the most common way to add a capital
    return 2  # other mixes of upper and lower case


# --- Dictionary words, with capitals and leetspeak --------------------------

# Common leetspeak substitutions, mapped back to the letter they replace.
LEET_MAP = str.maketrans(
    {
        "@": "a",
        "4": "a",
        "3": "e",
        "1": "i",
        "!": "i",
        "0": "o",
        "$": "s",
        "5": "s",
        "7": "t",
        "+": "t",
    }
)


@lru_cache(maxsize=1)
def load_wordlist() -> dict[str, int]:
    """Map each word in the wordlist to its rank (1 = most common)."""
    ranks: dict[str, int] = {}
    with open(WORDLIST_PATH, encoding="utf-8") as f:
        for line in f:
            word = line.strip().lower()
            if not word.startswith("#") and len(word) >= MIN_WORD_LEN and word not in ranks:
                ranks[word] = len(ranks) + 1
    return ranks


def find_dictionary(password: str, ranks: dict[str, int] | None = None) -> list[Match]:
    if ranks is None:
        ranks = load_wordlist()
    lower = password.lower()
    unleet = lower.translate(LEET_MAP)
    matches = []

    for i in range(len(password)):
        for j in range(i + MIN_WORD_LEN, len(password) + 1):
            plain = lower[i:j]
            word = plain if plain in ranks else unleet[i:j]
            if word not in ranks:
                continue
            rank = ranks[word]
            substitutions = sum(a != b for a, b in zip(plain, word, strict=True))  # 0 unless leetspeak
            bits = math.log2(rank + 1) + _capitalization_bits(password[i:j]) + substitutions
            detail = f"common word #{rank}"
            if substitutions:
                detail = f"'{word}' in leetspeak, {detail}"
            matches.append(Match("dictionary", password[i:j], i, j, bits, detail))
    return matches


# --- Repeats: "aaaa", "abcabc" ----------------------------------------------

GREEDY_REPEAT = re.compile(r"(.+)\1+", re.DOTALL)
LAZY_REPEAT = re.compile(r"(.+?)\1+", re.DOTALL)


def find_repeats(password: str, char_bits: float) -> list[Match]:
    matches = []
    pos = 0

    while greedy := GREEDY_REPEAT.search(password, pos):
        lazy = LAZY_REPEAT.search(password, pos)
        # Both start at the same place; keep whichever covers more.
        # "aabaab": lazy finds "aa", greedy finds "aabaab".
        m = max(lazy, greedy, key=lambda m: len(m.group(0)))
        token = m.group(0)

        if len(token) < MIN_REPEAT_LEN:
            pos = m.start() + 1
            continue

        unit = LAZY_REPEAT.fullmatch(token).group(1)
        count = len(token) // len(unit)
        # Guess the unit once, then how many times it repeats.
        bits = len(unit) * char_bits + math.log2(count)
        matches.append(Match("repeat", token, m.start(), m.end(), bits, f"'{unit}' repeated {count} times"))
        pos = m.end()
    return matches


# --- Sequences: "abcd", "1234", "9876" --------------------------------------

SEQUENCE_CLASSES = (string.ascii_lowercase, string.ascii_uppercase, string.digits)


def _sequence_class(c: str) -> str | None:
    return next((cls for cls in SEQUENCE_CLASSES if c in cls), None)


def find_sequences(password: str) -> list[Match]:
    matches = []
    i = 0

    while i < len(password) - 1:
        cls = _sequence_class(password[i])
        delta = ord(password[i + 1]) - ord(password[i])
        j = i + 1  # extend password[i:j] while it stays a sequence
        while (
            cls
            and delta in (1, -1)
            and j < len(password)
            and _sequence_class(password[j]) == cls
            and ord(password[j]) - ord(password[j - 1]) == delta
        ):
            j += 1

        if j - i >= MIN_SEQUENCE_LEN:
            # Guess the starting character, the length, and the direction.
            bits = math.log2(len(cls)) + math.log2(j - i) + (delta == -1)
            direction = "ascending" if delta == 1 else "descending"
            matches.append(Match("sequence", password[i:j], i, j, bits, direction))
        i = max(j - 1, i + 1)  # the next sequence may start where this one ends
    return matches


# --- Keyboard walks: "qwerty", "asdf", "1qaz2wsx" ---------------------------

# Rows of a US keyboard, plus its columns read top to bottom.
# A walk can go along any of them, forwards or backwards.
KEYBOARD_ROWS = [
    "`1234567890-=",
    "~!@#$%^&*()_+",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik,9ol.0p;/",
]
KEYBOARD_START_BITS = math.log2(2 * sum(len(row) for row in KEYBOARD_ROWS))


def find_keyboard_walks(password: str) -> list[Match]:
    lower = password.lower()
    matches = []

    for i in range(len(password)):
        for j in range(i + MIN_WALK_LEN, len(password) + 1):
            walk = lower[i:j]
            if any(walk in row for row in KEYBOARD_ROWS):
                detail = "keyboard row"
            elif any(walk in row[::-1] for row in KEYBOARD_ROWS):
                detail = "keyboard row, backwards"
            else:
                continue
            # Guess the starting key and the length (direction is in START_BITS).
            token = password[i:j]
            bits = KEYBOARD_START_BITS + math.log2(len(token)) + _capitalization_bits(token)
            matches.append(Match("keyboard", token, i, j, bits, detail))
    return matches


# --- Dates: "2006", "01012006", "010106", "1/1/2006" ------------------------

YEAR_MIN, YEAR_MAX = 1950, 2039
YEAR_BITS = math.log2(YEAR_MAX - YEAR_MIN + 1)
DAY_MONTH_BITS = math.log2(31 * 12)
DATE_BITS = {"year": YEAR_BITS, "day and month": DAY_MONTH_BITS, "date": DAY_MONTH_BITS + YEAR_BITS}
SEPARATOR_BITS = 2  # which of "-/._" was used

SEPARATED_DATE = re.compile(r"(\d{1,4})([-/._])(\d{1,2})\2(\d{1,4})")


def _is_year(text: str) -> bool:
    return len(text) == 4 and YEAR_MIN <= int(text) <= YEAR_MAX


def _is_day_month(a: str, b: str) -> bool:
    """True if a/b is a valid day/month or month/day."""
    x, y = int(a), int(b)
    return (1 <= x <= 31 and 1 <= y <= 12) or (1 <= x <= 12 and 1 <= y <= 31)


def _date_kind(digits: str) -> str | None:
    """Which kind of date (a key of DATE_BITS) a 4, 6 or 8-digit string is, if any."""
    if len(digits) == 4:
        if _is_year(digits):
            return "year"
        if _is_day_month(digits[:2], digits[2:]):
            return "day and month"
    elif len(digits) == 6:
        # ddmmyy, mmddyy or yymmdd
        if _is_day_month(digits[:2], digits[2:4]) or _is_day_month(digits[2:4], digits[4:]):
            return "date"
    elif len(digits) == 8:
        # ddmmyyyy, mmddyyyy or yyyymmdd
        day_first = _is_year(digits[4:]) and _is_day_month(digits[:2], digits[2:4])
        year_first = _is_year(digits[:4]) and _is_day_month(digits[4:6], digits[6:])
        if day_first or year_first:
            return "date"
    return None


def find_dates(password: str) -> list[Match]:
    matches = []

    for run in re.finditer(r"\d+", password):
        digits = run.group(0)
        for length in (4, 6, 8):
            for k in range(len(digits) - length + 1):
                if kind := _date_kind(digits[k : k + length]):
                    start = run.start() + k
                    token = digits[k : k + length]
                    matches.append(Match("date", token, start, start + length, DATE_BITS[kind], kind))

    for m in SEPARATED_DATE.finditer(password):
        first, _, middle, last = m.groups()
        day_first = (len(last) == 2 or _is_year(last)) and _is_day_month(first, middle)
        year_first = _is_year(first) and _is_day_month(middle, last)
        if day_first or year_first:
            bits = DATE_BITS["date"] + SEPARATOR_BITS
            matches.append(Match("date", m.group(0), m.start(), m.end(), bits, "date"))
    return matches


# --- Putting it together ----------------------------------------------------


def find_patterns(password: str, char_bits: float) -> list[Match]:
    """Every pattern found, including ones that overlap."""
    return (
        find_dictionary(password)
        + find_repeats(password, char_bits)
        + find_sequences(password)
        + find_keyboard_walks(password)
        + find_dates(password)
    )


def analyze(password: str, char_bits: float) -> tuple[float, list[Match]]:
    """Return the adjusted entropy and the patterns used to compute it.

    char_bits is what one random character is worth (raw entropy / length).
    The password is split into patterns and leftover random characters, in
    whichever way needs the fewest bits, because that is the cheapest way for
    an attacker to guess it. The result is never above the raw entropy.
    """
    n = len(password)
    ending_at: list[list[Match]] = [[] for _ in range(n + 1)]
    for m in find_patterns(password, char_bits):
        ending_at[m.end].append(m)

    # best[i] = fewest bits to guess the first i characters,
    # choice[i] = the pattern ending at i that achieves it (None: a random character).
    best = [0.0] * (n + 1)
    choice: list[Match | None] = [None] * (n + 1)
    for i in range(1, n + 1):
        best[i] = best[i - 1] + char_bits
        for m in ending_at[i]:
            cost = best[m.start] + m.bits + PATTERN_OVERHEAD_BITS
            if cost < best[i]:
                best[i], choice[i] = cost, m

    used = []
    i = n
    while i > 0:
        if m := choice[i]:
            used.append(m)
            i = m.start
        else:
            i -= 1
    return round(best[n], 2), used[::-1]
