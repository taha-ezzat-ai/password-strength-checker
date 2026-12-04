"""Turn a Result into readable text or JSON. Still no password in the output."""

from __future__ import annotations

import json

from .analyze import Result


def format_report(result: Result, as_json: bool = False) -> str:
    """Build a report string. The original password is never included."""
    if as_json:
        # JSON is useful if another program wants to read the result.
        payload = {
            "length": result.length,
            "lowercase": result.lowercase,
            "uppercase": result.uppercase,
            "digits": result.digits,
            "symbols": result.symbols,
            "score": result.score,
            "label": result.label,
            "pwned_count": result.pwned_count,
            "findings": [
                {
                    "code": item.code,
                    "severity": item.severity,
                    "message": item.message,
                }
                for item in result.findings
            ],
        }
        return json.dumps(payload, indent=2)

    # Human-readable block for the terminal.
    lines = [
        "Password hygiene report",
        "-----------------------",
        f"Length:    {result.length}",
        f"Lowercase: {result.lowercase}   Uppercase: {result.uppercase}",
        f"Digits:    {result.digits}   Symbols:   {result.symbols}",
        f"Score:     {result.score} / 100",
        f"Label:     {result.label}",
    ]
    if result.pwned_count is None:
        lines.append("Breach check: skipped (use --check-pwned to enable).")
    else:
        lines.append(f"Breach count: {result.pwned_count}")
    lines.append("")
    lines.append("Notes:")
    for item in result.findings:
        mark = {"good": "+", "warn": "!", "bad": "x"}.get(item.severity, "-")
        lines.append(f"  [{mark}] {item.message}")
    lines.append("")
    lines.append(
        "Reminder: a score is not a promise of safety. "
        "Use a unique password and a password manager."
    )
    return "\n".join(lines)
