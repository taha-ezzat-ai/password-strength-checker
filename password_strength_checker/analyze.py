"""Score a candidate password and explain the result in plain English.

The score is a teaching model, not a guarantee.
A "strong" label does not mean the password is safe to reuse.
The best habit is still: unique passwords, stored in a password manager.
"""

from __future__ import annotations

# dataclasses make a simple "bundle of fields" without writing a lot of code.
from dataclasses import dataclass, field

# We only need a few helpers from the standard library.
from typing import List

from .denylist import COMMON_PASSWORDS

# Keyboard and alphabet sequences we look for (length 4 or more).
# These are written in lowercase because we always compare a lowered copy.
KEYBOARD_ROWS = (
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",  # the alphabet backwards
    "0123456789",
    "9876543210",
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "lkjhgfdsa",
    "zxcvbnm",
    "mnbvcxz",
)


@dataclass
class Finding:
    """One short comment about the password (a strength or a weakness)."""

    # A short machine-friendly code, such as "too_short" or "has_digits".
    code: str
    # A sentence a person can read.
    message: str
    # "good" (helps strength), "warn" (a concern), or "bad" (serious problem).
    severity: str


@dataclass
class Result:
    """Everything the tool learned about one password, without saving it."""

    length: int
    # How many lowercase, uppercase, digits, and symbol characters we found.
    lowercase: int
    uppercase: int
    digits: int
    symbols: int
    # Integer from 0 (worst) to 100 (best in this simple model).
    score: int
    # A word such as "weak" or "strong".
    label: str
    findings: List[Finding] = field(default_factory=list)
    # None means "we did not ask the breach database".
    # 0 means "asked, and it was not found".
    # A positive number means "seen in that many known breaches".
    pwned_count: int | None = None


def _character_classes(password: str) -> tuple[int, int, int, int]:
    """Count lowercase, uppercase, digits, and other symbols."""
    lower = upper = digits = symbols = 0
    # Walk through the password one character at a time.
    for char in password:
        if char.islower():
            lower += 1
        elif char.isupper():
            upper += 1
        elif char.isdigit():
            digits += 1
        else:
            # Spaces, punctuation, and other symbols land here.
            symbols += 1
    return lower, upper, digits, symbols


def _has_repeated_run(password: str, min_run: int = 3) -> bool:
    """Return True if the same character appears min_run times in a row.

    Example: "aaa" or "1111" is a repeated run. "aba" is not.
    """
    # If the password is shorter than the run we care about, it cannot match.
    if len(password) < min_run:
        return False
    # Start at the beginning and grow the current run until the letter changes.
    run = 1
    previous = password[0]
    for char in password[1:]:
        if char == previous:
            run += 1
            if run >= min_run:
                return True
        else:
            run = 1
            previous = char
    return False


def _longest_sequence_hit(password: str, min_len: int = 4) -> str | None:
    """If the password contains a simple sequence, return that sequence.

    "abcd", "1234", and "qwerty" are examples of sequences that attackers try.
    """
    # We compare a lowercase copy so "AbCd" still counts as a sequence.
    lowered = password.lower()
    # We only look at chunks of length min_len or more.
    # Start with longer chunks so the message can show the real sequence.
    max_len = len(lowered)
    for size in range(max_len, min_len - 1, -1):
        for start in range(0, max_len - size + 1):
            chunk = lowered[start : start + size]
            for row in KEYBOARD_ROWS:
                if chunk in row:
                    return chunk
    return None


def _label_for_score(score: int) -> str:
    """Turn a number into a short English label."""
    if score < 20:
        return "very weak"
    if score < 40:
        return "weak"
    if score < 60:
        return "fair"
    if score < 80:
        return "strong"
    return "very strong"


def analyze_password(password: str, pwned_count: int | None = None) -> Result:
    """Build a Result for one password.

    The function does not print, does not write to disk, and does not
    send the password anywhere. The optional pwned_count is computed
    by a separate module, and only if the user asked for that check.
    """
    findings: List[Finding] = []

    length = len(password)
    lower, upper, digits, symbols = _character_classes(password)
    class_count = sum(1 for n in (lower, upper, digits, symbols) if n > 0)

    # --- Start a simple score we can explain in an interview ---
    # Length is the most important factor in this model.
    # We give 4 points per character up to 16 characters (maximum 64).
    score = min(length, 16) * 4
    # A little bonus if the password is at least 12 characters.
    if length >= 12:
        score += 6
        findings.append(
            Finding("length_ok", "Length is 12 or more, which helps a lot.", "good")
        )
    elif length < 8:
        score -= 20
        findings.append(
            Finding(
                "too_short",
                "This is shorter than 8 characters, which is too short.",
                "bad",
            )
        )
    else:
        findings.append(
            Finding(
                "length_modest",
                "Length is 8–11 characters. A longer passphrase would be safer.",
                "warn",
            )
        )

    # Each different character class adds a little variety.
    score += class_count * 8
    if class_count <= 1:
        findings.append(
            Finding(
                "one_class",
                "Only one type of character was used (for example only letters).",
                "warn",
            )
        )
    else:
        findings.append(
            Finding(
                "classes",
                f"Uses {class_count} character types (lower/upper/digit/symbol).",
                "good",
            )
        )

    # A password on a common list is treated as almost broken,
    # even if it looks "complex" at first glance (for example "P@ssw0rd").
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        score = min(score, 15)
        findings.append(
            Finding(
                "common_password",
                "This is a well-known common password (or a close variant).",
                "bad",
            )
        )

    sequence = _longest_sequence_hit(password)
    if sequence:
        score -= 15
        findings.append(
            Finding(
                "sequence",
                f'It contains a simple sequence: "{sequence}".',
                "warn",
            )
        )

    if _has_repeated_run(password):
        score -= 10
        findings.append(
            Finding(
                "repeated_run",
                "The same character is repeated 3 or more times in a row.",
                "warn",
            )
        )

    # If the optional breach check ran, we fold that result in here.
    if pwned_count is not None and pwned_count > 0:
        # A leaked password should never be scored as "strong".
        score = min(score, 20)
        findings.append(
            Finding(
                "pwned",
                f"This password appears in known breach data {pwned_count:,} time(s).",
                "bad",
            )
        )
    elif pwned_count == 0:
        findings.append(
            Finding(
                "not_in_pwned_sample",
                "It was not found in the Have I Been Pwned password range we asked.",
                "good",
            )
        )

    # Keep the score inside 0–100 so the label stays meaningful.
    score = max(0, min(100, score))
    label = _label_for_score(score)

    return Result(
        length=length,
        lowercase=lower,
        uppercase=upper,
        digits=digits,
        symbols=symbols,
        score=score,
        label=label,
        findings=findings,
        pwned_count=pwned_count,
    )
