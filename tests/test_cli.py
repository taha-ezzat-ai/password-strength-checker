
"""Tests for the command-line interface."""

from password_strength_checker.cli import main


def test_example_flag_prints_a_report(capsys):
    """--example lets tests and demos run without a hidden prompt."""
    code = main(["--example", "password123"])
    captured = capsys.readouterr()
    assert code == 0
    assert "Password hygiene report" in captured.out
    # The report must not print the example password back to the screen.
    assert "password123" not in captured.out


def test_empty_example_fails(capsys):
    """An empty string is not a useful candidate."""
    code = main(["--example", ""])
    captured = capsys.readouterr()
    assert code == 1
    assert "No password was entered" in captured.err
