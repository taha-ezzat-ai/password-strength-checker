"""Allow `python -m password_strength_checker` to start the command-line tool."""

# When Python is asked to run a package as a program, it looks for __main__.py.
from .cli import main

# The standard pattern: only call main() if this file is the entry point.
if __name__ == "__main__":
    raise SystemExit(main())
