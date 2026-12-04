
"""Tests for the k-anonymity helper, using a fake HTTP response (no network)."""

from io import BytesIO

from password_strength_checker.pwned import pwned_count, sha1_hex


class FakeResponse:
    """A tiny stand-in for the object urllib.urlopen returns."""

    def __init__(self, body: str):
        self._body = body.encode("utf-8")

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        # Nothing to close in this fake object.
        return False


def test_sha1_of_known_value():
    """SHA-1('password') is a well-known test vector."""
    # This official test vector is widely published; it is not a secret.
    assert sha1_hex("password") == "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_pwned_count_finds_a_matching_suffix():
    """If the fake API body contains our suffix, we return that count."""
    full = sha1_hex("password")
    suffix = full[5:]
    # Two other fake suffixes, plus the real one with a count of 3861493.
    body = f"00AABBCCDDEEFF00112233445566778899:10\n{suffix}:3861493\nFFFFEEDDCCBBAA:2\n"

    def fake_open(request, timeout=8):
        # The request URL must only contain the 5-character prefix, not the rest.
        assert full[:5] in request.full_url
        assert full[5:] not in request.full_url
        return FakeResponse(body)

    assert pwned_count("password", opener=fake_open) == 3861493


def test_pwned_count_returns_zero_when_suffix_is_absent():
    """If our suffix is not in the list, the password was not in that range hit."""

    def fake_open(request, timeout=8):
        return FakeResponse("AAAAAAAAAABBBBBBBBBBCCCCCCCCCC:7\n")

    assert pwned_count("password", opener=fake_open) == 0
