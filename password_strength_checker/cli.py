"""Command-line entry point for the password hygiene checker."""

from __future__ import annotations

import argparse
import getpass
import sys

from .analyze import analyze_password
from .pwned import pwned_count
from .report import format_report


def build_parser() -> argparse.ArgumentParser:
    """Describe the flags a user can pass."""
    parser = argparse.ArgumentParser(
        description=(
            "Score a candidate password and explain the weaknesses. "
            "The password is never written to a file or to the report."
        )
    )
    parser.add_argument(
        "--check-pwned",
        action="store_true",
        help=(
            "Optionally ask the Have I Been Pwned range API whether this "
            "password appears in known breaches. Only a 5-character hash "
            "prefix is sent, never the password itself."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the report as JSON instead of plain text.",
    )
    parser.add_argument(
        "--example",
        metavar="PASSWORD",
        help=(
            "Use this example value instead of a hidden prompt. "
            "Only for demos and tests. Do not put a real password here, "
            "because command-line arguments can be saved in shell history."
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the tool. Return 0 on success, 1 on a usage or network error."""
    parser = build_parser()
    args = parser.parse_args(argv)

    # Prefer a hidden prompt. --example exists only so README demos and
    # automated tests can run without a person typing.
    if args.example is not None:
        password = args.example
    else:
        # getpass does not echo the characters to the screen.
        try:
            password = getpass.getpass("Candidate password (input hidden): ")
        except (EOFError, KeyboardInterrupt):
            print("\nCancelled.", file=sys.stderr)
            return 1

    if password == "":
        print("No password was entered.", file=sys.stderr)
        return 1

    breach_count = None
    if args.check_pwned:
        try:
            breach_count = pwned_count(password)
        except ConnectionError as exc:
            print(f"Warning: {exc}", file=sys.stderr)
            breach_count = None

    result = analyze_password(password, pwned_count=breach_count)
    print(format_report(result, as_json=args.json))
    return 0
