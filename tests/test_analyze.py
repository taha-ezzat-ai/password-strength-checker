
"""Tests for the scoring rules. These never talk to the network."""

from password_strength_checker.analyze import analyze_password


def test_short_common_password_is_very_weak():
    """A famous short password should be labelled very weak or weak."""
    result = analyze_password("password")
    assert result.length == 8
    assert result.score <= 15
    assert result.label in {"very weak", "weak"}
    codes = [item.code for item in result.findings]
    assert "common_password" in codes


def test_p_at_ssw0rd_is_still_treated_as_common():
    """Adding a symbol and a zero does not save a well-known variant."""
    result = analyze_password("P@ssw0rd")
    codes = [item.code for item in result.findings]
    assert "common_password" in codes
    assert result.score <= 15


def test_long_passphrase_scores_better_than_short_symbol_password():
    """A long phrase should beat a short 'complex-looking' password."""
    short = analyze_password("P@ssw0rd")
    long_phrase = analyze_password("correct horse battery staple example")
    assert long_phrase.length > short.length
    assert long_phrase.score > short.score
    assert long_phrase.label in {"fair", "strong", "very strong"}


def test_character_class_counts():
    """The counter should split lower, upper, digits, and symbols correctly."""
    result = analyze_password("Abc123!!")
    assert result.lowercase == 2
    assert result.uppercase == 1
    assert result.digits == 3
    assert result.symbols == 2
    assert result.length == 8


def test_repeated_run_is_flagged():
    """Three identical characters in a row should produce a warning."""
    result = analyze_password("helloooWorld2026!")
    codes = [item.code for item in result.findings]
    assert "repeated_run" in codes


def test_simple_sequence_is_flagged():
    """A keyboard or alphabet sequence such as 'abcd' should be noted."""
    result = analyze_password("abcdXYZ2026!")
    codes = [item.code for item in result.findings]
    assert "sequence" in codes


def test_pwned_count_caps_the_score():
    """If the breach check found a hit, the score must not look 'strong'."""
    clean = analyze_password("a fairly long unique passphrase 2026")
    leaked = analyze_password(
        "a fairly long unique passphrase 2026",
        pwned_count=12345,
    )
    assert leaked.score <= 20
    assert leaked.score <= clean.score
    codes = [item.code for item in leaked.findings]
    assert "pwned" in codes


def test_zero_pwned_count_adds_a_good_note():
    """A zero from the API means 'not found in that list', not 'skipped'."""
    result = analyze_password("a fairly long unique passphrase 2026", pwned_count=0)
    codes = [item.code for item in result.findings]
    assert "not_in_pwned_sample" in codes
    assert result.pwned_count == 0


def test_report_does_not_include_the_password():
    """The printed report must never echo the secret we just scored."""
    from password_strength_checker.report import format_report

    secret = "SuperSecret-Example-99"
    result = analyze_password(secret)
    text = format_report(result)
    json_text = format_report(result, as_json=True)
    assert secret not in text
    assert secret not in json_text
    assert "Score:" in text
    assert '"score"' in json_text
