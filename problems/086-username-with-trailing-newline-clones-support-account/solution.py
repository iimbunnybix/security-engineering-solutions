"""Reject usernames with a trailing newline that slipped past the regex.

Sign-up validated usernames with re.match(r"^[a-z0-9_]{3,20}$", name). In
Python, `$` also matches just *before* a trailing "\\n", so "support\\n" was
accepted, rendered exactly like the real "support" account and broke the CSV
audit log onto a new line. This module matches the whole string with
re.fullmatch and an explicit ASCII character class, and rejects (never strips)
anything else.
"""
from __future__ import annotations

import re
from typing import Callable

MIN_USERNAME_LENGTH = 3
MAX_USERNAME_LENGTH = 20

# WHY an explicit class: \w and \d match Unicode letters and digits (e.g. the
# Arabic-Indic digit "\u0663"), which look like other characters on screen.
# No re.IGNORECASE either: with it, [a-z] also matches the Kelvin sign
# "\u212a", which looks like "K".
USERNAME_PATTERN = re.compile(f"[a-z0-9_]{{{MIN_USERNAME_LENGTH},{MAX_USERNAME_LENGTH}}}")


class InvalidUsername(ValueError):
    """The username is not allowed."""


# --- original version -----------------------------------------------------
def naive_is_valid_username(name: str) -> bool:
    """The bug: `$` matches at the end of the string OR before a final newline."""
    return re.match(r"^[a-z0-9_]{3,20}$", name) is not None


# --- fixed version --------------------------------------------------------
def is_valid_username(name: object) -> bool:
    """True only if the *entire* value is 3-20 of a-z, 0-9 or underscore."""
    if not isinstance(name, str):
        return False
    # WHY fullmatch: it must consume the whole string, so a trailing "\n" fails.
    # Equivalent to re.match(r"\A[a-z0-9_]{3,20}\Z", name); `\Z` (unlike `$`)
    # matches only at the very end.
    return USERNAME_PATTERN.fullmatch(name) is not None


def validate_username(name: object) -> str:
    """Return the username unchanged, or raise InvalidUsername.

    WHY reject instead of strip: if "support\\n" were silently turned into
    "support", two different inputs would mean the same account, and any code
    path that used the raw value before stripping would still see the newline.
    """
    if not is_valid_username(name):
        raise InvalidUsername(f"invalid username: {name!r}")
    return name


class UserRegistry:
    """In-memory sign-up store; `validator` lets tests compare old and new."""

    def __init__(self, validator: Callable[[str], str] = validate_username) -> None:
        self.validator = validator
        self.usernames: set[str] = set()

    def register(self, name: str) -> str:
        """Validate and store a new username; refuse duplicates."""
        username = self.validator(name)
        if username in self.usernames:
            raise InvalidUsername(f"username taken: {username!r}")
        self.usernames.add(username)
        return username


def naive_validator(name: str) -> str:
    """Adapter so UserRegistry can run with the original check."""
    if not naive_is_valid_username(name):
        raise InvalidUsername(f"invalid username: {name!r}")
    return name
