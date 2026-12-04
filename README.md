# Password Strength & Hygiene Checker

A small Python tool that scores a *candidate* password and explains the weaknesses in plain English.

**This is a learning project.** Read the code, change it, run the tests, and then write the "What I learned" section in your own words before you publish the repository. Do not describe the project as work you wrote unaided if you still need the comments to explain it.

## What it does

- Reads a candidate password from a hidden prompt (the characters are not shown).
- Counts length and character types (lowercase, uppercase, digits, symbols).
- Looks for common passwords, simple sequences such as `abcd` or `1234`, and repeated characters.
- Prints a score out of 100, a short label, and a list of notes.
- **Never stores, logs, or writes the password to a file.** The report also does not print the password back.

## What it does not do

- It is not a password cracker and not a tool for attacking other people's accounts.
- It does not replace a password manager.
- A "strong" label is only the result of a simple teaching model. It is not a guarantee.

## Why this design

Attackers often start with *common* passwords, short passwords, and simple sequences — not with random guessing of every possible string. The tool is meant to show those weaknesses clearly.

The optional breach check uses the [Have I Been Pwned Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords). Only the first five characters of a SHA-1 hash are sent to the API. The rest of the comparison happens on your computer. This idea is called *k-anonymity*. The check is **off** unless you pass `--check-pwned`.

## How to run

You need Python 3.10 or newer.

```bash
cd password-strength-checker
python3 -m venv .venv
source .venv/bin/activate   # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Hidden prompt (recommended for a real candidate password):

```bash
python -m password_strength_checker
```

Demo / screenshot mode (do **not** put a real password here; it can be saved in your shell history):

```bash
python -m password_strength_checker --example 'password123'
```

Optional breach check, and optional JSON output:

```bash
python -m password_strength_checker --example 'password123' --check-pwned
python -m password_strength_checker --example 'password123' --json
```

## Sample output

```text
Password hygiene report
-----------------------
Length:    11
Lowercase: 8   Uppercase: 0
Digits:    3   Symbols:   0
Score:     15 / 100
Label:     very weak
Breach check: skipped (use --check-pwned to enable).

Notes:
  [!] Length is 8–11 characters. A longer passphrase would be safer.
  [+] Uses 2 character types (lower/upper/digit/symbol).
  [x] This is a well-known common password (or a close variant).

Reminder: a score is not a promise of safety. Use a unique password and a password manager.
```

(The exact score can change if you later edit the scoring rules — that is fine, as long as the tests still match your rules.)

## Tests

```bash
pytest
```

All tests run offline. The Have I Been Pwned tests use a fake response, so they do not need the internet and they do not send any hash prefix.

## Project layout

```text
password_strength_checker/   # the Python package
  analyze.py                 # scoring and explanations
  denylist.py                # a short list of common passwords
  pwned.py                   # optional k-anonymity breach check
  report.py                  # text and JSON output
  cli.py                     # command-line flags
tests/
EXPLAIN_AR.md                # Arabic walk-through of the code
```

## Privacy

- The password is kept in memory only while the program runs.
- Do not use `--example` with a real password.
- If you enable `--check-pwned`, only a 5-character hash prefix is sent to Have I Been Pwned.

## What I learned

> Fill this in yourself after you run the tool, read `EXPLAIN_AR.md`, and change at least one scoring rule. Write in your own words (English or Arabic). This section is part of being honest about the work.

- I learned …
- One rule I changed or would change is …
- The k-anonymity check works by …
- A limitation of this tool is …

## License

MIT License. Copyright (c) 2026 Taha Ezzat.

## References

- [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) — digital identity guidelines (length and password advice)
- [OWASP Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)
- [Have I Been Pwned API: Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords)
- Python docs: [getpass](https://docs.python.org/3/library/getpass.html), [hashlib](https://docs.python.org/3/library/hashlib.html)
