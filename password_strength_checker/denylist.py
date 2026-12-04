"""A small list of very common passwords.

A real attacker starts with lists like this (and much larger ones).
If a password is on a short common list, it is already a poor choice,
even if it contains a symbol or a capital letter.

This list is tiny on purpose, so a student can read every item.
It is not a complete dictionary of bad passwords.
"""

# We store the words in lowercase so we can compare case-insensitively.
# Example: "Password123" and "password123" are treated as the same idea.
COMMON_PASSWORDS = {
    "password",
    "password1",
    "password123",
    "passw0rd",
    "p@ssw0rd",
    "p@ssword",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty",
    "qwerty123",
    "abc123",
    "admin",
    "admin123",
    "welcome",
    "welcome123",
    "letmein",
    "iloveyou",
    "monkey",
    "dragon",
    "master",
    "login",
    "guest",
    "changeme",
    "secret",
    "football",
    "baseball",
    "whatever",
    "trustno1",
}
