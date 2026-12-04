"""Optional check: has this password appeared in known data breaches?

We use the Have I Been Pwned *Pwned Passwords range API*.
That API is designed so we never send the password, and we never
send the full hash either.

How k-anonymity works here (you should be able to explain this):

1. We compute SHA-1 of the password on this computer.
2. We take only the first 5 hex characters of that hash (the "prefix").
3. We ask the API: "Give me all suffixes that start with this prefix."
4. We compare the rest of *our* hash locally to the list we got back.
5. If there is a match, the number next to that suffix is the breach count.

Official API docs:
https://haveibeenpwned.com/API/v3#PwnedPasswords

This module is off unless the user passes --check-pwned.
The tool still works if the network is down: we raise a clear error
and the caller can show the offline score only.
"""

from __future__ import annotations

# hashlib gives us SHA-1. We use SHA-1 only because that is what this
# particular API requires. SHA-1 is not a good password-storage hash.
import hashlib
import urllib.error
import urllib.request

# The official range endpoint. The prefix is appended by our code.
RANGE_URL = "https://api.pwnedpasswords.com/range/"

# Have I Been Pwned asks clients to send a User-Agent that names the app.
USER_AGENT = "password-strength-checker/1.0 (student learning project)"


def sha1_hex(password: str) -> str:
    """Return the SHA-1 hash of the password, as 40 hexadecimal characters."""
    # encode("utf-8") turns the text into bytes, which hashlib needs.
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest()
    # Uppercase matches the API response format (it returns uppercase hex).
    return digest.upper()


def pwned_count(password: str, opener=None) -> int:
    """Return how many times this password appears in the breach corpus.

    `opener` is a hook for tests. In real use we leave it as None and
    call urllib.request.urlopen. Tests pass a fake opener so we do not
    need the internet, and so we never send even a prefix during tests.
    """
    full_hash = sha1_hex(password)
    prefix = full_hash[:5]
    suffix = full_hash[5:]

    url = RANGE_URL + prefix
    request = urllib.request.Request(
        url,
        headers={"User-Agent": USER_AGENT},
        method="GET",
    )

    # Tests can inject a fake function that looks like urlopen.
    open_fn = opener or urllib.request.urlopen
    try:
        # A short timeout so a dead network does not freeze the program.
        with open_fn(request, timeout=8) as response:
            # The body is plain text: one "SUFFIX:COUNT" line per hash.
            body = response.read().decode("utf-8", errors="replace")
    except urllib.error.URLError as exc:
        # Convert a low-level network error into a clearer message.
        raise ConnectionError(
            "Could not reach the Have I Been Pwned API. "
            "The offline score is still valid."
        ) from exc

    # Look at each line and compare suffixes on this computer only.
    for line in body.splitlines():
        # Some lines might be empty; skip them.
        if not line.strip():
            continue
        # The API uses a colon between the suffix and the count.
        if ":" not in line:
            continue
        remote_suffix, _, count_text = line.partition(":")
        if remote_suffix.strip().upper() == suffix:
            # The count can contain commas in some formats; keep digits only.
            digits = "".join(ch for ch in count_text if ch.isdigit())
            return int(digits) if digits else 0
    # No matching suffix means this exact hash was not in the list we got.
    return 0
