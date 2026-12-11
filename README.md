# Password Security Auditor

[![CI](https://img.shields.io/github/actions/workflow/status/truonghienminh-HCMUT/password-security-auditor/ci.yml?style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/truonghienminh-HCMUT/password-security-auditor/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)

A command-line tool that tells you how strong a password **really** is, checks
whether it has leaked in a data breach without ever sending it anywhere, and
generates strong passwords and passphrases.

Most strength meters only count character types, so `Password123!` looks
"strong": it is 12 characters long and has upper case, lower case, digits and
a symbol. This tool looks for the patterns attackers try first (common words,
names, dates, keyboard walks, sequences, repeats) and scores the password the
way an attacker would guess it.

```
$ pwaudit
Enter your password:            ← typed at a hidden prompt: Minh01012006

--- PASSWORD AUDIT RESULTS ---
Length: 12 characters
Entropy if random: 71.45 bits
Entropy after pattern check: 25.14 bits
Rating: WEAK

Patterns found (characters hidden):
  WWWWDDDDDDDD
  W  dictionary  characters 1-4    among the 1,000 most common passwords
  D  date        characters 5-12   date

Suggestions to improve your password:
- Avoid common passwords, words and names; leetspeak (p@ssw0rd) does not help.
- Avoid dates and years, especially birthdays.
- Add a special character, such as !, @, #, $ or %.

--- BREACH CHECK RESULTS ---
[OK] This password was not found in any known data breaches.
```

`Minh01012006` has never leaked, but it is still weak: a name followed by a
birthday. A breach check alone would call it safe.

## Features

- **Pattern-aware strength**: finds dictionary words (including capitals and
  leetspeak such as `p@ssw0rd`), names, dates, keyboard walks (`qwerty`,
  `1qaz2wsx`), sequences (`abc`, `9876`) and repeats (`aaaa`, `abcabc`).
  Includes common Vietnamese passwords and names (`anhyeuem`, `matkhau`).
- **Breach check** against [Have I Been Pwned](https://haveibeenpwned.com/Passwords)
  using k-anonymity: only 5 characters of the password's hash leave your machine.
- **Generator** for random passwords and [Diceware](https://www.eff.org/dice)
  passphrases, using the cryptographically secure `secrets` module.
- **Scriptable**: JSON output and passwords read from standard input.
- **Private by design**: the password is never a command-line argument (those
  end up in your shell history), and breach answers are cached locally so a
  repeated check needs no network. The report, JSON included, never shows the
  password or any part of it: patterns are given by position (`characters 1-4`),
  and a common word by how common it is, not its exact rank, which would name it.

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/truonghienminh-HCMUT/password-security-auditor.git
cd password-security-auditor
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install .
```

This installs the `pwaudit` command. Without installing, run
`python -m pwaudit` from the project folder instead.

## Usage

```bash
pwaudit                           # audit a password typed at a hidden prompt
pwaudit check --offline           # skip the breach check
pwaudit check --json              # print the result as JSON
pwaudit check --no-cache          # do not read or write the breach cache
echo "$PW" | pwaudit check --stdin --json   # for scripts

pwaudit generate                  # a random 16-character password
pwaudit generate --length 24 --no-symbols
pwaudit generate --words 6        # a passphrase, e.g. runner-alumni-fridge-evolution-unclaimed-numerous
pwaudit generate --count 5 --json
```

Run `pwaudit -h`, `pwaudit check -h` or `pwaudit generate -h` for every option.
`pwaudit check` exits with 1 if no password was entered, or if it is longer
than 256 characters. If the breach check fails (no network, or an answer that
is not HIBP's list of hashes), the report says so instead of calling the
password safe.

## How it works

### 1. Entropy if random

The classic formula is `length × log2(pool size)`, where the pool is the set of
character types used (26 lower case, 26 upper case, 10 digits, 32 symbols).
It is only correct for passwords **picked at random**, which is why
`Password123!` gets 78.66 bits from it.

### 2. Entropy after the pattern check

[`patterns.py`](pwaudit/patterns.py) finds every pattern in the password, and
gives each one a cost: roughly the number of guesses (in bits) an attacker
needs to hit it.

| Pattern | Example | Cost (bits) |
|---|---|---|
| Common word or password | `password`, `Minh` | log2(rank in the wordlist) + capitals + leetspeak substitutions |
| Repeat | `aaaa`, `abcabc` | the repeated block, plus log2(times repeated) |
| Sequence | `abcd`, `9876` | log2(alphabet size) + log2(length) + direction |
| Keyboard walk | `qwerty`, `1qaz2wsx` | log2(starting keys) + log2(length) |
| Date | `2006`, `01012006`, `1/1/2006` | log2(days × months × years) |

It then splits the password into patterns and leftover random characters in
whichever way costs the fewest bits, with dynamic programming, like Dropbox's
[zxcvbn](https://github.com/dropbox/zxcvbn). The result is never higher than
the random-entropy estimate.

| Password | Entropy if random | After pattern check | Rating |
|---|---|---|---|
| `Password123!` | 78.66 | 16.05 | WEAK |
| `aaaaaaaaaaaaaaaa` | 75.21 | 9.70 | WEAK |
| `Minh01012006` | 71.45 | 25.14 | WEAK |
| `x7#Kq9!mZ2&v` | 78.66 | 78.66 | STRONG |

A password found in a breach is rated **WEAK** whatever its entropy: it is
already in every attacker's wordlist.

### 3. Breach check with k-anonymity

```mermaid
%%{init: {"sequence": {"mirrorActors": false}}}%%
sequenceDiagram
    participant You as pwaudit (your machine)
    participant HIBP as api.pwnedpasswords.com
    You->>You: SHA-1("Password123!") = 49EFE · F5F70D47AD...
    You->>HIBP: GET /range/49EFE  (first 5 characters only)
    HIBP-->>You: every known hash suffix after 49EFE, with counts
    You->>You: look for F5F70D47AD... in the list → 295,527 times
```

The service only ever sees a 5-character prefix shared by hundreds of leaked
passwords, so it cannot tell which one you checked. Answers are padded
(`Add-Padding`) so their size gives nothing away either, and cached for 7 days
in `~/.cache/password-security-auditor/`. The cache holds only HIBP's public
answers, never a password or a full hash.

### 4. Generator

Passwords and passphrases come from `secrets`, never `random` (whose output can
be predicted). Because they are truly random, their entropy is exact: six words
from the 7,776-word EFF list give 77.5 bits, as strong as a random 12-character
password and far easier to remember.

## Limitations

- Pattern costs are estimates, good for ranking passwords, not exact numbers.
- Only words in the bundled wordlist are recognized: `Tr0ub4dor&3` is not
  flagged, because `troubadour` is not in it.
- Keyboard walks assume a US QWERTY layout.

## Development

```bash
pip install -e ".[dev]"      # editable install with pytest, pytest-cov and ruff
pytest                       # run the tests (no network needed: HIBP is mocked)
pytest --cov                 # with a coverage report
ruff check .                 # lint
ruff format .                # format
```

GitHub Actions runs the lint and the tests on Linux, Windows and macOS for
every supported Python version on each push and pull request.

```
pwaudit/
├── cli.py          command line: parsing, printing, entry point
├── strength.py     entropy, rating, suggestions; audit() puts it together
├── patterns.py     pattern detection and the adjusted entropy
├── breach.py       Have I Been Pwned check and its cache
├── generator.py    random passwords and passphrases
└── data/           wordlists
tests/              one test file per module
```

## Credits

- [Have I Been Pwned](https://haveibeenpwned.com/) by Troy Hunt, for the Pwned Passwords API.
- [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation (CC BY 3.0 US).
- [SecLists](https://github.com/danielmiessler/SecLists) by Daniel Miessler et al. (MIT), for
  [`10k-most-common.txt`](https://github.com/danielmiessler/SecLists/blob/master/Passwords/Common-Credentials/10k-most-common.txt),
  the 10,000 most common passwords. `pwaudit/data/common_passwords.txt` is this list with
  common Vietnamese passwords and names added at the top.
- [zxcvbn](https://github.com/dropbox/zxcvbn) by Dropbox, for the idea of pattern-based scoring.

## License

The code is under the [MIT License](LICENSE). The bundled word lists keep their
own licenses (MIT and CC BY 3.0 US): see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
