"""Password reset codes that work only for the account they were sent to.

To reset a password, users typed a six-digit code from an email. The server
only checked that the code existed, not whose code it was. An attacker asked
for a code for his own account and used it to set a new password for someone
else's. This version looks the code up by account and purpose, so a code can
only do the one thing it was created for.
"""
from __future__ import annotations

import hmac
import secrets
from dataclasses import dataclass
from typing import Callable

CODE_DIGITS = 6
CODE_LIFETIME_SECONDS = 600
MAX_WRONG_ATTEMPTS = 5
PURPOSE_RESET_PASSWORD = "reset-password"
PURPOSE_CONFIRM_EMAIL = "confirm-email"


def random_code() -> str:
    """Six random digits from the secure random generator, with leading zeros."""
    return f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"


class NaiveCodeStore:
    """Original version: one set with all codes that are currently valid."""

    def __init__(self, create_code: Callable[[], str] = random_code) -> None:
        self._create_code = create_code
        self._valid_codes: set[str] = set()

    def issue(self, account: str) -> str:
        """Create a code; the account is used for sending the email, but is not stored."""
        code = self._create_code()
        self._valid_codes.add(code)
        return code

    def check(self, account: str, code: str) -> bool:
        """True if the code exists. The account is never compared: this is the bug."""
        if code not in self._valid_codes:
            return False
        self._valid_codes.remove(code)
        return True


@dataclass
class IssuedCode:
    code: str
    expires_at: float
    wrong_attempts: int = 0


class CodeStore:
    """Fixed version: every code belongs to one account and one purpose."""

    def __init__(self, clock: Callable[[], float], create_code: Callable[[], str] = random_code) -> None:
        self._clock = clock
        self._create_code = create_code
        self._codes: dict[tuple[str, str], IssuedCode] = {}

    def issue(self, account: str, purpose: str) -> str:
        """Create a code for this account and purpose; an older one stops working."""
        code = self._create_code()
        self._codes[(account, purpose)] = IssuedCode(code, self._clock() + CODE_LIFETIME_SECONDS)
        return code

    def check(self, account: str, purpose: str, code: str) -> bool:
        """True once, if this code was issued for exactly this account and purpose."""
        key = (account, purpose)
        issued = self._codes.get(key)
        if issued is None:
            return False
        if self._clock() >= issued.expires_at:
            del self._codes[key]
            return False
        # Compare bytes: compare_digest refuses text with non-ASCII characters.
        if not hmac.compare_digest(issued.code.encode("utf-8"), code.encode("utf-8")):
            self._count_wrong_attempt(key, issued)
            return False
        # A code is used up by its first success.
        del self._codes[key]
        return True

    def _count_wrong_attempt(self, key: tuple[str, str], issued: IssuedCode) -> None:
        """Throw the code away after a few wrong guesses, because six digits can be guessed."""
        issued.wrong_attempts += 1
        if issued.wrong_attempts >= MAX_WRONG_ATTEMPTS:
            del self._codes[key]


def naive_reset_password(store: NaiveCodeStore, passwords: dict[str, str],
                         account: str, code: str, new_password: str) -> bool:
    """Original endpoint: trusts the account name that arrives together with the code."""
    if not store.check(account, code):
        return False
    passwords[account] = new_password
    return True


def reset_password(store: CodeStore, passwords: dict[str, str],
                   account: str, code: str, new_password: str) -> bool:
    """Fixed endpoint: only a reset code of this very account changes its password."""
    if not store.check(account, PURPOSE_RESET_PASSWORD, code):
        return False
    passwords[account] = new_password
    return True
