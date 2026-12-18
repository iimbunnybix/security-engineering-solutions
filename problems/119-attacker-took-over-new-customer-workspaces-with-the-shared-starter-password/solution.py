"""Account setup with a one-time link instead of a shared starter password.

When sales opened a workspace for a new customer, the admin account was created
with the same starter password for everyone and a "must change password at
first login" flag. The password was printed in onboarding guides, so anyone
could log in to a workspace whose admin had not done so yet. The flag did not
help: the attacker logged in first, chose a new password, and owned the
workspace. This version creates the account with no usable password and sends
a random, single-use, expiring setup token; only whoever holds the token can
set the first password.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass, field

SETUP_TOKEN_BYTES = 32
SETUP_TOKEN_LIFETIME_SECONDS = 72 * 3600
# The value every naive account started with; built here, not a real secret.
SHARED_STARTER_PASSWORD = "Welcome" + "-" + "2026"
MIN_PASSWORD_LENGTH = 12
PBKDF2_ITERATIONS = 10_000


class SetupError(Exception):
    """The setup token is unknown, used or expired, or the password is too weak."""


def hash_password(password: str, salt: bytes) -> bytes:
    """Slow salted hash; the low iteration count keeps the tests fast."""
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ITERATIONS)


def hash_token(token: str) -> str:
    """Tokens are stored hashed, so a database leak does not hand out setup links."""
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Account:
    email: str
    password_salt: bytes = field(default_factory=lambda: secrets.token_bytes(16))
    password_hash: bytes | None = None     # None = no password can match
    must_change_password: bool = False

    def set_password(self, password: str) -> None:
        self.password_hash = hash_password(password, self.password_salt)
        self.must_change_password = False

    def password_matches(self, password: str) -> bool:
        if self.password_hash is None:
            return False
        candidate = hash_password(password, self.password_salt)
        return hmac.compare_digest(candidate, self.password_hash)


@dataclass
class SetupToken:
    email: str
    expires_at: float
    used: bool = False


class Directory:
    """Accounts and pending setup tokens for all workspaces."""

    def __init__(self) -> None:
        self.accounts: dict[str, Account] = {}
        self.setup_tokens: dict[str, SetupToken] = {}

    def login(self, email: str, password: str) -> bool:
        account = self.accounts.get(email)
        return account is not None and account.password_matches(password)

    def naive_create_admin(self, email: str) -> None:
        """Original onboarding: shared starter password plus a change-at-first-login flag."""
        account = Account(email)
        account.set_password(SHARED_STARTER_PASSWORD)
        account.must_change_password = True
        self.accounts[email] = account

    def naive_first_login_change(self, email: str, old_password: str, new_password: str) -> bool:
        """Whoever logs in first with the starter password picks the real one."""
        account = self.accounts[email]
        if not (account.must_change_password and account.password_matches(old_password)):
            return False
        account.set_password(new_password)
        return True

    def create_admin(self, email: str, now: float) -> str:
        """Fixed onboarding: no password yet; return a setup token to email to the admin."""
        self.accounts[email] = Account(email)
        token = secrets.token_urlsafe(SETUP_TOKEN_BYTES)
        expires_at = now + SETUP_TOKEN_LIFETIME_SECONDS
        self.setup_tokens[hash_token(token)] = SetupToken(email, expires_at)
        return token

    def complete_setup(self, token: str, new_password: str, now: float) -> str:
        """Set the first password with a valid token; return the account's email."""
        record = self.setup_tokens.get(hash_token(token))
        if record is None or record.used or now >= record.expires_at:
            raise SetupError("setup link is invalid or expired; ask for a new one")
        if len(new_password) < MIN_PASSWORD_LENGTH:
            raise SetupError(f"password must have at least {MIN_PASSWORD_LENGTH} characters")
        # Mark used before anything else so the link can never be replayed.
        record.used = True
        self.accounts[record.email].set_password(new_password)
        return record.email
