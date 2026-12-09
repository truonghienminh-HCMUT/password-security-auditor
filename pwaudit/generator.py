"""Generate random passwords and passphrases.

Use the `secrets` module for this, not `random`. `random` is meant for
simulations, and its output can be predicted after seeing a few hundred values.
`secrets` uses the operating system's cryptographically secure generator.

Since these are truly random, their entropy is exact. Even an attacker who
knows exactly how they were made (this file included) still has to try half
of all 2^entropy possibilities on average.
"""

import math
import secrets
import string
from functools import lru_cache
from pathlib import Path

DICEWARE_PATH = Path(__file__).parent / "data" / "eff_large_wordlist.txt"

SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"


def generate_password(length: int = 16, use_symbols: bool = True) -> tuple[str, float]:
    """Return a random password and its entropy in bits.

    The password always has at least one lowercase letter, one uppercase
    letter, one digit and (unless use_symbols is False) one symbol, so it
    passes the character rules many websites still have.
    """
    classes = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if use_symbols:
        classes.append(SYMBOLS)
    if length < len(classes):
        raise ValueError(f"length must be at least {len(classes)}")

    pool = "".join(classes)
    # Keep drawing whole passwords until one has every class. Redrawing the
    # whole thing, rather than patching in a missing class, keeps every valid
    # password equally likely.
    while True:
        password = "".join(secrets.choice(pool) for _ in range(length))
        if all(any(c in cls for c in password) for cls in classes):
            break

    # Requiring every class rules out a few passwords, but for 8+ characters
    # that costs less than a bit, so the simple formula is close enough.
    return password, round(length * math.log2(len(pool)), 2)


@lru_cache(maxsize=1)
def load_diceware() -> list[str]:
    with open(DICEWARE_PATH, encoding="utf-8") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def generate_passphrase(words: int = 6, separator: str = "-") -> tuple[str, float]:
    """Return a passphrase of random words and its entropy in bits.

    Six words from the 7776-word list give about 77.5 bits. That's as strong as
    a random 12-character password, and much easier to remember and type.
    """
    if words < 1:
        raise ValueError("words must be at least 1")
    wordlist = load_diceware()
    chosen = [secrets.choice(wordlist) for _ in range(words)]
    return separator.join(chosen), round(words * math.log2(len(wordlist)), 2)
