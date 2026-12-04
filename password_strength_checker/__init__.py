"""Password Strength & Hygiene Checker.

This package never stores or logs the password you type.
It only keeps the value in memory while it runs, then it is gone.
"""

# These names are the public "front door" of the package.
# Other files can do: from password_strength_checker import analyze_password
from .analyze import analyze_password, Result, Finding
from .pwned import pwned_count
from .report import format_report

__all__ = ["analyze_password", "Result", "Finding", "pwned_count", "format_report"]
