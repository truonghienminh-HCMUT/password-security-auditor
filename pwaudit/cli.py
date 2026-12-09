"""Command line for the Password Security Auditor.

Usage:
  python -m pwaudit                     audit a password (prompts for it)
  python -m pwaudit check --json        audit, print the result as JSON
  python -m pwaudit check --offline     audit without the breach check
  python -m pwaudit generate            generate a random password
  python -m pwaudit generate --words 6  generate a passphrase
  python -m pwaudit -h                  show every option

The password can't be passed as a command-line argument, because arguments
end up in your shell history and other programs can see them. Type it at the
hidden prompt, or pipe it in with --stdin.
"""

import argparse
import getpass
import json
import sys

from .generator import generate_passphrase, generate_password, load_diceware
from .strength import audit

COMMANDS = ("check", "generate")
DEFAULT_LENGTH = 16
# The pattern check gets slower with the square of the length. A few hundred
# characters is instant, but piping in a whole file by mistake would hang.
MAX_PASSWORD_LENGTH = 256

# The letter each pattern kind gets in the pattern map. "." is a random character.
MAP_LETTERS = {"dictionary": "W", "repeat": "R", "sequence": "S", "keyboard": "K", "date": "D"}
MAP_RANDOM = "."


def pattern_map(length: int, patterns: list[dict]) -> str:
    """Return a map of where the patterns are, like "WWWWWWWWSSSS", without any real characters."""
    cells = [MAP_RANDOM] * length
    for p in patterns:
        cells[p["start"] : p["end"]] = MAP_LETTERS[p["kind"]] * (p["end"] - p["start"])
    return "".join(cells)


def print_report(result: dict) -> None:
    print("\n--- PASSWORD AUDIT RESULTS ---")
    print(f"Length: {result['length']} characters")
    print(f"Entropy if random: {result['entropy_if_random']} bits")
    print(f"Entropy after pattern check: {result['entropy']} bits")
    print(f"Rating: {result['rating']}")

    if result["patterns"]:
        print("\nPatterns found (characters hidden):")
        print(f"  {pattern_map(result['length'], result['patterns'])}")
        for p in result["patterns"]:
            where = f"characters {p['start'] + 1}-{p['end']}"
            print(f"  {MAP_LETTERS[p['kind']]}  {p['kind']:<10}  {where:<16}  {p['detail']}")

    if result["suggestions"]:
        print("\nSuggestions to improve your password:")
        for suggestion in result["suggestions"]:
            print(f"- {suggestion}")

    print("\n--- BREACH CHECK RESULTS ---")
    breach = result["breach"]
    if breach["error"]:
        print(f"[!] Could not check for breaches: {breach['error']}")
    elif not breach["checked"]:
        print("[-] Breach check skipped (--offline).")
    elif breach["count"]:
        times = "time" if breach["count"] == 1 else "times"
        print(f"[WARNING] This password has appeared {breach['count']:,} {times} in known data breaches.")
        print("Stop using it and change it on every account where you use it.")
    else:
        print("[OK] This password was not found in any known data breaches.")


def cmd_check(args: argparse.Namespace) -> int:
    if args.stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        if not args.json:
            print("=" * 55, "PASSWORD SECURITY AUDITOR & BREACH CHECKER", "=" * 55, sep="\n")
        try:
            password = getpass.getpass("Enter your password: ")
        except EOFError:  # Ctrl+D, or there was nothing to read
            password = ""

    if not password:
        print("[!] No password entered.", file=sys.stderr)
        return 1
    if len(password) > MAX_PASSWORD_LENGTH:
        print(f"[!] Password too long: at most {MAX_PASSWORD_LENGTH} characters.", file=sys.stderr)
        return 1

    result = audit(password, check_breach=not args.offline, use_cache=not args.no_cache)
    if args.json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    else:
        print_report(result)
    return 0


def cmd_generate(args: argparse.Namespace) -> int:
    if args.words:
        results = [generate_passphrase(args.words, args.separator) for _ in range(args.count)]
        label = "Passphrase"
        how = f"{args.words} random words from a {len(load_diceware()):,}-word list"
    else:
        length = args.length or DEFAULT_LENGTH
        results = [generate_password(length, not args.no_symbols) for _ in range(args.count)]
        label = "Password"
        how = f"{length} random characters" + (", no symbols" if args.no_symbols else "")

    passwords = [pw for pw, _ in results]
    entropy = results[0][1]  # every result has the same entropy
    if args.json:
        print(json.dumps({"passwords": passwords, "entropy": entropy, "method": how}, indent=2))
    else:
        print(*(f"{label}: {pw}" for pw in passwords), sep="\n")
        print(f"\nEntropy: {entropy} bits ({how})")
    return 0


def int_between(low: int, high: int):
    """An argparse type that only accepts an int between low and high."""

    def parse(text: str) -> int:
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value

    return parse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m pwaudit",
        description="Audit password strength, check for breaches, and generate strong passwords.",
    )
    sub = parser.add_subparsers(dest="command", metavar="{check,generate}")

    check = sub.add_parser("check", help="audit a password (the default)")
    check.add_argument(
        "--stdin",
        action="store_true",
        help="read the password from standard input instead of a hidden prompt",
    )
    check.add_argument("--offline", action="store_true", help="skip the breach check")
    check.add_argument(
        "--no-cache", action="store_true", help="do not read or write the local breach-check cache"
    )
    check.add_argument("--json", action="store_true", help="print the result as JSON")
    check.set_defaults(func=cmd_check)

    gen = sub.add_parser("generate", help="generate a random password or passphrase")
    kind = gen.add_mutually_exclusive_group()
    # No default here on purpose. With a default of 16, argparse wouldn't see
    # "--length 16 --words 6" as a clash, so cmd_generate fills in the default.
    kind.add_argument(
        "--length", type=int_between(8, 128), help=f"password length (default: {DEFAULT_LENGTH})"
    )
    kind.add_argument(
        "--words",
        type=int_between(3, 20),
        help="generate a passphrase of this many words instead (6 is a good choice)",
    )
    gen.add_argument("--no-symbols", action="store_true", help="letters and digits only")
    gen.add_argument("--separator", default="-", help="between passphrase words (default: -)")
    gen.add_argument("--count", type=int_between(1, 50), default=1, help="how many to generate")
    gen.add_argument("--json", action="store_true", help="print the result as JSON")
    gen.set_defaults(func=cmd_generate)

    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # No command means "check", so "pwaudit --json" is the same as "pwaudit check --json".
    if not argv or argv[0] not in (*COMMANDS, "-h", "--help"):
        argv = ["check", *argv]
    args = build_parser().parse_args(argv)
    return args.func(args)


def run() -> None:
    """Entry point for both `pwaudit` and `python -m pwaudit`."""
    # On Windows, pipes default to the old code page (e.g. cp1252), which would
    # read a piped "mậtkhẩu" as 11 characters and check the wrong hash. stdin
    # gets utf-8-sig because PowerShell sometimes puts a BOM in front of piped
    # text, and we don't want that counted as part of the password.
    sys.stdin.reconfigure(encoding="utf-8-sig")
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding="utf-8")
    try:
        sys.exit(main())
    except KeyboardInterrupt:  # Ctrl+C at the prompt should just exit, without a traceback
        print(file=sys.stderr)
        sys.exit(130)
